#!/usr/bin/env bash
set -euo pipefail

# Dispatches a downloaded Unix artifact to the repository's existing backend
# test suites, keyed by the matrix backend id. Unsupported backends fail
# explicitly rather than reporting a false-success placeholder job.

usage() {
    echo "Usage: $0 <bubblewrap|lxc|microvm|seatbelt> <binary-directory>" >&2
}

if [[ $# -ne 2 ]]; then
    usage
    exit 2
fi

backend="$1"
binary_directory="$(cd "$2" && pwd)"
script_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_root/../.." && pwd)"
test_script_root="$repo_root/tests/scripts"
release_directory="$repo_root/src/target/release"

run_filesystem_probe_tests() {
    local executable="$binary_directory/mxc-filesystem-probe-tests"
    local cases=("${backend}_launch_rejects_stalled_paths")
    if [[ "$backend" == "bubblewrap" ]]; then
        cases+=(bubblewrap_mount_paths_reject_stalls)
    elif [[ "$backend" == "lxc" ]]; then
        cases+=(lxc_mount_paths_reject_stalls)
    fi
    test -f "$executable"
    chmod +x "$executable"
    for case in "${cases[@]}"; do
        local test_name="core_modules::mxc_common::filesystem_probe::launch_tests::scenarios::$case"
        "$executable" --list --ignored --exact "$test_name" | grep -Fx "$test_name: test"
        "$executable" --ignored --exact "$test_name"
    done
}

case "$backend" in
    microvm)
        # Keep unwired commands explicit so accidental activation fails loudly.
        # Future test script: run_microvm_tests.sh
        echo "The MicroVM CI backend is not wired to an artifact-only Linux test entry point yet." >&2
        exit 2
        ;;
    bubblewrap)
        if [[ "$EUID" -eq 0 ]]; then
            echo "Bubblewrap SDK lifecycle regressions require an unprivileged caller." >&2
            exit 2
        fi
        executable="$binary_directory/mxc-filesystem-probe-tests"
        if [[ ! -f "$executable" ]]; then
            echo "Missing Bubblewrap SDK lifecycle test binary: $executable" >&2
            exit 1
        fi
        if [[ ! -f "$binary_directory/mxc-process-probe" ]]; then
            echo "Missing Bubblewrap namespace observer: $binary_directory/mxc-process-probe" >&2
            exit 1
        fi
        chmod +x "$executable" "$binary_directory/mxc-process-probe"
        for case in unprivileged_sdk_wait_retires_the_namespace \
            unprivileged_sdk_pidfd_policy_preserves_spawn \
            unprivileged_sdk_pidfd_confirmation_failure_remains_an_error; do
            test_name="backend_modules::bubblewrap::common::identity::tests::$case"
            if ! "$executable" --list --ignored --exact "$test_name" | grep -Fx "$test_name: test"; then
                echo "Missing Bubblewrap SDK lifecycle test: $test_name" >&2
                exit 1
            fi
            MXC_BWRAP_TESTS_REQUIRE_EXECUTION=1 "$executable" --ignored --exact "$test_name"
        done
        run_filesystem_probe_tests
        # Existing Linux shell tests locate binaries under src/target/release.
        test -x "$binary_directory/lxc-exec"
        test -f "$binary_directory/unix-test-proxy"
        mkdir -p "$release_directory"
        cp -a "$binary_directory/." "$release_directory/"
        chmod +x "$release_directory/lxc-exec" "$release_directory/unix-test-proxy"
        # Strict: a skip on a provisioned runner means a prerequisite vanished,
        # not that the assertion held. Without this the job goes green having
        # verified none of the directional enforcement.
        MXC_BWRAP_TESTS_REQUIRE_EXECUTION=1 bash "$test_script_root/run_bwrap_all_tests.sh"

        if ! sudo -n true 2>/dev/null; then
            echo "Bubblewrap CI requires passwordless sudo for root identity, capability" \
                 "and inbound default-deny tests." >&2
            exit 2
        fi
        if ! sudo -n env LXC_EXEC="$release_directory/lxc-exec" \
            bash "$test_script_root/run_bwrap_identity_rejection_test.sh"; then
            echo "The Bubblewrap root identity rejection test failed or skipped." >&2
            exit 1
        fi
        capability_log="$(mktemp)"
        if ! sudo -n env LXC_EXEC="$release_directory/lxc-exec" \
            bash "$test_script_root/run_bwrap_capabilities_test.sh" | tee "$capability_log"; then
            echo "The Bubblewrap root capability test failed or skipped." >&2
            exit 1
        fi
        if [[ "$(tail -n 1 "$capability_log")" != \
            "Bubblewrap capability test complete: isolated, firewall, proxy." ]]; then
            echo "The Bubblewrap root capability test did not complete every mode." >&2
            exit 1
        fi
        rm -f "$capability_log"
        for script in run_bwrap_dns_test.sh run_bwrap_resolver_isolation_test.sh \
            run_bwrap_root_lifetime_test.sh; do
            if ! sudo -n env LXC_EXEC="$release_directory/lxc-exec" \
                bash "$test_script_root/$script"; then
                echo "The Bubblewrap root test $script failed or skipped." >&2
                exit 1
            fi
        done
        for case in root_sdk_streaming_and_pty_use_mapped_identity \
            root_backend_hostname_pin_uses_mapped_identity \
            root_resolver_inputs_use_mapped_identity \
            root_missing_denied_path_overlay_uses_mapped_identity \
            root_launch_fails_closed_when_the_watchdog_cannot_open_the_sandbox \
            root_launch_fails_closed_when_the_watchdog_cannot_signal_the_sandbox \
            root_account_lookups_stop_at_the_validation_deadline; do
            identity_test="backend_modules::bubblewrap::common::identity::tests::$case"
            "$binary_directory/mxc-filesystem-probe-tests" --list --ignored --exact "$identity_test" \
                | grep -Fx "$identity_test: test"
            sudo -n "$binary_directory/mxc-filesystem-probe-tests" --ignored --exact "$identity_test"
        done

        # A skip here means a prerequisite is missing on the runner, not that
        # the assertion passed. Translate it into an explicit failure so the
        # inbound guarantee can never be reported as verified without running.
        inbound_status=0
        sudo -n bash "$test_script_root/run_bwrap_inbound_deny_test.sh" || inbound_status=$?
        if [[ $inbound_status -eq 77 ]]; then
            echo "The Bubblewrap inbound default-deny test skipped for a missing prerequisite;" \
                 "prepare-linux-host.sh should have installed slirp4netns, nsenter, iptables," \
                 "and iproute2. Failing rather than reporting an unverified guarantee." >&2
            exit 1
        fi
        exit "$inbound_status"
        ;;
    lxc)
        run_filesystem_probe_tests
        test -x "$binary_directory/lxc-exec"
        test -f "$binary_directory/unix-test-proxy"
        mkdir -p "$release_directory"
        cp -a "$binary_directory/." "$release_directory/"
        chmod +x "$release_directory/lxc-exec" "$release_directory/unix-test-proxy"

        # Each entry pairs a test executable with one exact regression name.
        for regression in \
            wxc_e2e_tests_e2e_lxc_network_capability:invalid_identity_mapping_configurations_are_rejected \
            wxc_e2e_tests_e2e_lxc_network_capability:cancelling_startup_preserves_a_stopped_container \
            wxc_e2e_tests_e2e_lxc_network_capability:failed_startup_waits_for_cleanup_after_one_minute \
            wxc_e2e_tests_e2e_lxc_network_capability:successful_startup_does_not_time_out_the_workload \
            wxc_e2e_tests_e2e_lxc_static_network:existing_containers_keep_their_static_network_configuration \
            wxc_e2e_tests_e2e_lxc_static_network:address_reservation_retries_activation_without_accepting_mismatches \
            wxc_e2e_tests_e2e_lxc_static_network:ctrl_c_during_address_acquisition_removes_temporary_host_networking \
            streaming_lxc:streaming_lxc_delivers_termination_signals_despite_host_mask; do
            executable="$release_directory/${regression%%:*}"
            test_name="${regression#*:}"
            test -f "$executable"
            chmod +x "$executable"
            "$executable" --list --exact "$test_name" | grep -Fx "$test_name: test"
            MXC_LXC_TESTS_REQUIRE_EXECUTION=1 "$executable" --exact "$test_name"
        done

        # A skip here means a prerequisite disappeared on a runner provisioned
        # to execute this suite, so turn it into a failure rather than a
        # vacuously green gate.
        MXC_LXC_TESTS_REQUIRE_EXECUTION=1 bash "$test_script_root/run_lxc_all_tests.sh"
        ;;
    seatbelt)
        run_filesystem_probe_tests
        test -x "$binary_directory/mxc-exec-mac"
        test -x "$binary_directory/unix-test-proxy"
        mkdir -p "$release_directory"
        # In CI these differ (artifact dir vs. build dir); running locally
        # against src/target/release they are the same and cp would error.
        if [[ "$(cd "$binary_directory" && pwd)" != "$(cd "$release_directory" && pwd)" ]]; then
            cp -a "$binary_directory/." "$release_directory/"
        fi
        chmod +x "$release_directory/mxc-exec-mac" "$release_directory/unix-test-proxy"
        # No strict-mode toggle: this suite has no skip path at all. Every
        # prerequisite it needs is one a provisioned macOS runner is expected
        # to have, so an absent one is a failure by construction.
        bash "$test_script_root/run_seatbelt_all_tests.sh"
        ;;
    *)
        usage
        exit 2
        ;;
esac

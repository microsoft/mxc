// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::common::{assert_v09_introduces, assert_v11_introduces};

#[test]
fn wslc_config_is_introduced_in_v09() {
    assert_v09_introduces(
        r#""wslc": {
            "targetOs": "linux",
            "image": "ubuntu",
            "cpuCount": 2,
            "memoryMb": 4096,
            "gpu": false,
            "storagePath": "C:\\mxc",
            "portMappings": [
                {"windowsPort": 8080, "containerPort": 80, "protocol": "tcp"}
            ]
        }"#,
    );
}

#[test]
fn wslc_named_volumes_are_introduced_in_v11() {
    assert_v11_introduces(
        r#""wslc": {
            "storagePath": "C:\\mxc",
            "namedVolumes": [
                {"name": "cache", "containerPath": "/cache"}
            ]
        }"#,
    );
}
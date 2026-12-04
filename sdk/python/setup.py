import os
import tomllib
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel


class NativeDistribution(Distribution):
    def has_ext_modules(self):
        return True


class NativeWheel(bdist_wheel):
    def run(self):
        project = Path(__file__).parent
        name = tomllib.loads((project / "pyproject.toml").read_text())["project"]["name"]
        native = project / "src" / "mxc" / "_native"
        if name == "microsoft-mxc-nvx-runtime-win-amd64":
            manifest = project / "src/mxc_nvx_runtime/aci-edge-sandboxes/bundle-manifest.json"
            if not manifest.is_file():
                raise RuntimeError("Stage the signed optional runtime before building its wheel.")
        elif not any(
            (native / name).is_file()
            for name in (
                "mxc_ffi.dll",
                "libmxc_ffi.so",
                "libmxc_ffi.dylib",
            )
        ):
            raise RuntimeError("Stage the matching MXC native runtime before building a wheel.")
        super().run()

    def get_tag(self):
        _, _, platform = super().get_tag()
        return "py3", "none", os.environ.get("MXC_WHEEL_PLATFORM", platform)


setup(distclass=NativeDistribution, cmdclass={"bdist_wheel": NativeWheel})

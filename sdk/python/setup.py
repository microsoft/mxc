import os
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel


class NativeDistribution(Distribution):
    def has_ext_modules(self):
        return True


class NativeWheel(bdist_wheel):
    def run(self):
        native = Path(__file__).parent / "src" / "mxc" / "_native"
        if not any(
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

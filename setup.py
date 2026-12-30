#!/usr/bin/env python3
from __future__ import annotations

import re
import os
import setuptools
import pathlib
import sys
import toml

from contextlib import suppress
from setuptools import Extension
from setuptools.command.build_ext import build_ext as _build_ext
from setuptools.errors import SetupError


class BuildCommand(_build_ext):
    """
    Custom command for building the Cython extensions. Every extension has a pure Python module of
    the same name that refinery uses when the extension is missing. A package build, such as the one
    pip runs to install refinery, therefore leaves out any extension that cannot be built, so that
    installing refinery does not depend on a C compiler. An inplace build requires every extension,
    because it is how the extensions are built for testing them.

    On macOS, Python passes a flag to the compiler that reports unreachable code. The C code that
    Cython generates always contains some, so the command turns that warning off.

    The command also fixes a Windows issue for building Cython extensions: as the setup imports
    refinery modules, loaded Cython extension get loaded and are locked by the OS. The default
    inplace build fails because it cannot overwrite the locked file.
    The workaround renames existing .pyd files before the build. Windows allows renaming open files
    even when they are locked for deletion. After the build, the renamed files are cleaned up on a
    best-effort basis.
    """
    _renamed: dict[str, str] = {}

    def _require_every_extension(self):
        available = {ext.name for ext in self.extensions}
        if missing := [name for name in EXTENSION_DICT if name not in available]:
            raise SetupError(F'an inplace build needs every extension, these cannot be built: {", ".join(missing)}')

    def _rename_locked_extensions(self):
        if not self.inplace:
            return
        for ext in self.extensions:
            if not os.path.exists(fullpath := self.get_ext_fullpath(ext.name)):
                continue
            renamed = F'{fullpath}.old'
            with suppress(OSError):
                os.remove(renamed)
            with suppress(OSError):
                os.rename(fullpath, renamed)
                self._renamed[fullpath] = renamed

    def _cleanup_renamed(self):
        for renamed in self._renamed.values():
            with suppress(OSError):
                os.remove(renamed)

    def build_extensions(self):
        if self.compiler.compiler_type == 'unix':
            for ext in self.extensions:
                ext.extra_compile_args.append('-Wno-unreachable-code')
        _build_ext.build_extensions(self)

    def run(self):
        if self.inplace:
            self._require_every_extension()
        for ext in self.extensions:
            ext.optional = not self.inplace
        self._renamed.clear()
        self._rename_locked_extensions()
        try:
            _build_ext.run(self)
        finally:
            self._cleanup_renamed()


__minver__ = '3.11'
__github__ = 'https://github.com/binref/refinery/'
__gitraw__ = 'https://raw.githubusercontent.com/binref/refinery/'
__author__ = 'Jesko Huettenhain'
__slogan__ = 'A toolkit to transform and refine (mostly) binary data.'
__topics__ = [
    'Development Status :: 3 - Alpha',
    'Operating System :: OS Independent',
    'Programming Language :: Python :: 3 :: Only',
    'Topic :: Security',
    'Topic :: Security :: Cryptography',
    'Topic :: System :: Archiving :: Compression'
]

EXTENSION_DICT = {
    'refinery.lib.fast.a3x'       : 'refinery/lib/fast/a3x.pyx',
    'refinery.lib.fast.aplib'     : 'refinery/lib/fast/aplib.pyx',
    'refinery.lib.fast.argon2'    : 'refinery/lib/fast/argon2.pyx',
    'refinery.lib.fast.blz'       : 'refinery/lib/fast/blz.pyx',
    'refinery.lib.fast.cab'       : 'refinery/lib/fast/cab.pyx',
    'refinery.lib.fast.jsonable'  : 'refinery/lib/fast/jsonable.pyx',
    'refinery.lib.fast.lzfse'     : 'refinery/lib/fast/lzfse.pyx',
    'refinery.lib.fast.lzjb'      : 'refinery/lib/fast/lzjb.pyx',
    'refinery.lib.fast.lzw'       : 'refinery/lib/fast/lzw.pyx',
    'refinery.lib.fast.xpress'    : 'refinery/lib/fast/xpress.pyx',
    'refinery.lib.fast.pkware'    : 'refinery/lib/fast/pkware.pyx',
    'refinery.lib.fast.scramble'  : 'refinery/lib/fast/scramble.pyx',
    'refinery.lib.fast.zipcrypto' : 'refinery/lib/fast/zipcrypto.pyx',
    'refinery.lib.seven.deflate'  : 'refinery/lib/seven/deflate.pyx',
    'refinery.lib.seven.huffman'  : 'refinery/lib/seven/huffman.pyx',
    'refinery.lib.seven.lzx'      : 'refinery/lib/seven/lzx.pyx',
    'refinery.lib.unrar.unpack50' : 'refinery/lib/unrar/unpack50.pyx',
    'refinery.lib.unrar.filters'  : 'refinery/lib/unrar/filters.pyx',
}

EXTENSION_LIST = [
    Extension(key, [value]) for key, value in EXTENSION_DICT.items()]


class DisableExtCommand(setuptools.Command):
    description = 'Rename all in-place Cython extensions to .old so they are not loaded.'
    user_options = []

    def initialize_options(self):
        pass

    def finalize_options(self):
        pass

    def run(self):
        count = 0
        for ext in EXTENSION_LIST:
            name = ext.name
            # Compute the expected filename for this platform
            fullpath = os.path.join(*name.split('.'))
            import importlib.machinery
            for suffix in importlib.machinery.EXTENSION_SUFFIXES:
                candidate = fullpath + suffix
                if os.path.exists(candidate):
                    renamed = F'{candidate}.old'
                    with suppress(OSError):
                        os.remove(renamed)
                    try:
                        os.rename(candidate, renamed)
                        print(F'disabled: {candidate} -> {renamed}')
                        count += 1
                    except OSError as e:
                        print(F'failed to disable {candidate}: {e}')
        if count:
            print(F'Disabled {count} extension(s).')
        else:
            print('No extensions found to disable.')


class EnableExtCommand(setuptools.Command):
    description = 'Restore previously disabled (.old) Cython extensions.'
    user_options = []

    def initialize_options(self):
        pass

    def finalize_options(self):
        pass

    def run(self):
        count = 0
        for ext in EXTENSION_LIST:
            name = ext.name
            fullpath = os.path.join(*name.split('.'))
            import importlib.machinery
            for suffix in importlib.machinery.EXTENSION_SUFFIXES:
                candidate = fullpath + suffix + '.old'
                if os.path.exists(candidate):
                    original = fullpath + suffix
                    with suppress(OSError):
                        os.remove(original)
                    try:
                        os.rename(candidate, original)
                        print(F'enabled: {candidate} -> {original}')
                        count += 1
                    except OSError as e:
                        print(F'failed to enable {candidate}: {e}')
        if count:
            print(F'Enabled {count} extension(s).')
        else:
            print('No disabled extensions found to restore.')


class DeployCommand(setuptools.Command):
    description = 'Tag and push new release.'
    user_options = []

    def initialize_options(self):
        pass

    def finalize_options(self):
        pass

    @staticmethod
    def main():
        import subprocess
        import shlex
        import refinery
        import os

        from pathlib import Path

        DEVNULL = open(os.devnull, 'wb')

        def run(cmd):
            print(F'run: {cmd}')
            return subprocess.check_call(
                shlex.split(cmd),
                stdout=DEVNULL,
                stderr=DEVNULL,
                cwd=os.getcwd(),
            )

        root = Path(refinery.__file__).parent.parent
        os.chdir(root)

        try:
            run(F'git tag {refinery.__version__}')
            run(R'git push')
            run(R'git push --tags')
        except subprocess.CalledProcessError as E:
            print(F'error: {E!s}')
            return 1
        else:
            return 0

    def run(self):
        sys.exit(self.main())


def get_config():
    sys.path.insert(0, str(pathlib.Path(__file__).parent.absolute()))

    import refinery
    import refinery.__unit__
    import refinery.lib.shared

    import importlib
    import pkgutil

    from refinery.lib.environment import environment
    from refinery.lib.loader import get_all_entry_points

    for _, name, _ in pkgutil.iter_modules(refinery.lib.shared.__path__):
        # populate all shared dependencies
        importlib.import_module(F'refinery.lib.shared.{name}')

    def get_setup_extras(requirements: list[str] | None = None):
        deps_by_level: dict[int, set[str]] = {}
        for executable in (
            refinery.lib.shared.GlobalDependenciesDummy,
            *get_all_entry_points(),
        ):
            if executable.optional_dependencies:
                for level, deps in executable.optional_dependencies.items():
                    bucket = deps_by_level.setdefault(level, set())
                    bucket.update(deps)
            if executable.required_dependencies:
                if requirements is not None:
                    requirements.extend(executable.required_dependencies)
        l1 = deps_by_level.get(1, set())
        l2 = deps_by_level.get(2, set())
        l3 = deps_by_level.get(3, set())
        extras = {
            'default': list(l1),
            'extended': list(l1 | l2),
            'all': list(l1 | l2 | l3),
        }
        return extras

    def get_setup_readme(filename: str | pathlib.Path | None = None):
        if filename is None:
            filename = pathlib.Path(__file__).parent.joinpath('README.md')
        with open(filename, 'r', encoding='UTF8') as README:
            def complete_link(match):
                link: str = match[1]
                if any(link.lower().endswith(xt) for xt in ('jpg', 'gif', 'png', 'svg')):
                    return F'({__gitraw__}master/{link})'
                else:
                    return F'({__github__}blob/master/{link})'
            readme = README.read()
            return re.sub(R'(?<=\])\((?!\w+://)(.*?)\)', complete_link, readme)

    def get_setup_common() -> dict:
        return dict(
            version=refinery.__version__,
            long_description=get_setup_readme(),
            author=__author__,
            description=__slogan__,
            long_description_content_type='text/markdown',
            url=__github__,
            python_requires=F'>={__minver__}',
            classifiers=__topics__,
        )

    def normalize_name(name: str, separator: str = '-'):
        return separator.join([segment for segment in name.strip('_').split('_')])

    prefix = environment.prefix.value or ''

    if prefix == '!':
        console_scripts = []
    else:
        console_scripts = [
            F'{prefix}{normalize_name(name)}={path}:{name}.run'
            for name, path in refinery.__unit__.UNITS.items()
        ]
    console_scripts.append('binref=refinery.explore:explorer')
    settings = get_setup_common()
    settings['classifiers'] += [
        'Topic :: System :: Shells',
        'Topic :: Utilities'
    ]

    ppcfg: dict[str, dict[str, list[str]]] = toml.load('pyproject.toml')
    requirements = ppcfg['build-system']['requires']

    extras = get_setup_extras(requirements)
    config = get_setup_common()

    if environment.no_extensions.value:
        ext = []
    else:
        try:
            import Cython.Build as cy
            ext = cy.cythonize(EXTENSION_LIST, nthreads=os.cpu_count() or 1, exclude_failures=True)
        except Exception:
            ext = []

    config.update(
        name=refinery.__distribution__,
        packages=setuptools.find_packages(include=('refinery*',)),
        install_requires=requirements,
        extras_require=extras,
        include_package_data=True,
        entry_points={'console_scripts': console_scripts},
        cmdclass={
            'deploy': DeployCommand,
            'build_ext': BuildCommand,
            'disable_ext': DisableExtCommand,
            'enable_ext': EnableExtCommand,
        },
        ext_modules=ext,
    )

    return config


if __name__ == '__main__':
    setuptools.setup(**get_config())

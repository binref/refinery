from __future__ import annotations

from re import Match

from refinery.lib.meta import metavars
from refinery.lib.types import Param, buf
from refinery.units.pattern import Arg, RefinedMatch, SingleRegexTransformUnit


class resub(SingleRegexTransformUnit, docs=(
    '{0}\n\nSubstitutions are interpreted as format strings: {SingleRegexTransformUnit}'
)):
    """
    A unit for performing substitutions based on a binary regular expression pattern.
    """
    def __init__(
        self,
        regex: Param[str, Arg(
            help='Regular expression to be searched and replaced. The default is "{default}".')
        ] = '\\s+',
        subst: Param[buf, Arg('subst', help=(
            'Substitution value: use {1} for group 1, {0} for entire match. The default value is '
            'an empty string, i.e. matches are removed from the input by default.'
        ))] = B'',
        unesc: Param[bool, Arg.Switch('-n', help=(
            'Interpret and replace string escape sequences in the substutution expression.'
        ))] = False,
        multiline=False, ignorecase=False, count=0
    ):
        super().__init__(
            regex=regex,
            subst=subst,
            unesc=unesc,
            multiline=multiline,
            ignorecase=ignorecase,
            count=count,
        )

    def process(self, data):
        def repl(match: Match[bytes]):
            refined = RefinedMatch(match, pattern.groups, pattern.groupindex)
            r = meta.format_bin(
                spec,
                self.codec,
                refined.grouplist(B''),
                refined.groupdict(B''),
                escaped=escaped,
            )
            self.log_debug('substitution:', repr(r), clip=True)
            return r
        self.log_info('pattern:', getattr(self.regex, 'pattern', self.regex))
        self.log_info('replace:', self.args.subst)
        meta = metavars(data)
        escaped = self.args.unesc
        spec = self.args.subst.decode('ascii', 'backslashreplace')
        pattern = self.regex
        sub = pattern.sub
        if self.args.count:
            from functools import partial
            sub = partial(sub, count=self.args.count)
        return sub(repl, data)

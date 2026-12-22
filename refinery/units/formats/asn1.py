from __future__ import annotations

from collections import Counter

from refinery.lib.asn1.defs import ROOT_SCHEMAS
from refinery.lib.asn1.reader import Decoding, Issue, decode_element, plain
from refinery.lib.asn1.schema import ANY, ASN1SchemaMismatch
from refinery.lib.asn1.tree import Budget, parse
from refinery.lib.types import Param
from refinery.units import Arg
from refinery.units.formats import JSONEncoderUnit

_FORMATS = {name.casefold(): (name, schema, floor) for name, schema, floor in ROOT_SCHEMAS}


def _format_name(name: str) -> str:
    try:
        return _FORMATS[name.casefold()][0]
    except KeyError:
        return name


class asn1(JSONEncoderUnit):
    """
    Parse ASN.1 (BER/DER) encoded structures and convert them to JSON.

    When a format is named, the input is decoded as that format as far as it fits: parts that do
    not fit it are shown in their raw form, under a key of three dots where they fit no field, and
    the log names them. Where a format offers alternatives that a tag tells apart, the one found is
    shown under its name. Without a name, the unit uses the first of its formats that the input
    fits without any problem, except inside the nested encodings that the format declares, such as
    the values of certificate extensions. The formats are X.509 certificates, CRLs and certificate
    requests, PKCS#1, PKCS#7 and CMS, PKCS#8, PKCS#12, EC private keys, RFC 3161 time stamps, OCSP
    and LDAP. Short structures can fit a format that they are not, so the format chosen this way
    is a guess. When no format fits, the raw form is shown: SEQUENCE and SET become lists, INTEGER
    becomes a number, OBJECT IDENTIFIER becomes a resolved name, a BIT STRING with unused bits
    becomes the text of its bits, and elements with other tags become objects with tag and value
    fields. The contents of strings are never decoded as encodings in the raw form. Only the first
    element of the input is decoded; bytes after it are reported in the log.
    """
    def __init__(
        self,
        format: Param[str | None, Arg.Choice(
            'format', choices=[name for name, _, _ in ROOT_SCHEMAS], type=_format_name, nargs='?', metavar='format', help=(
                'Decode the input as this format, one of: {choices}. By default, the first format that the input fits is '
                'used.'))] = None,
        encode=None, digest=None, arrays=False
    ):
        super().__init__(format=format, encode=encode, digest=digest, arrays=arrays)

    def _decoded(self, view: memoryview) -> Decoding | None:
        budget = Budget()
        if (node := parse(view, budget=budget)) is None:
            return None
        if rest := view[node.end:]:
            if any(rest):
                self.log_warn(F'{len(rest)} bytes after the element at offset 0x{node.end:X} are not decoded')
            else:
                self.log_info(F'{len(rest)} bytes of zero padding after the element')
        if (name := self.args.format) is not None:
            try:
                name, schema, _ = _FORMATS[name.casefold()]
            except KeyError:
                raise ValueError(F'Unknown format: {name}')
            self.log_info(F'decoding as {name}')
            return decode_element(view, node, schema, budget=budget)
        size = node.end - node.start
        for name, schema, floor in ROOT_SCHEMAS:
            if size < floor:
                continue
            try:
                decoding = decode_element(view, node, schema, strict=True, budget=budget)
            except ASN1SchemaMismatch:
                continue
            self.log_info(F'decoded as {name}')
            return decoding
        return decode_element(view, node, ANY, budget=budget)

    def _report(self, problems: list[Issue]):
        for problem, count in Counter(issue.problem for issue in problems).most_common():
            positions = [
                F'0x{issue.offset:X} ({issue.detail})' if issue.detail else F'0x{issue.offset:X}'
                for issue in problems if issue.problem is problem
            ]
            listed = ', '.join(positions[:10])
            more = F' and at {count - 10} more offsets' if count > 10 else ''
            self.log_warn(F'{problem.value} at {listed}{more}')

    def process(self, data):
        if (decoding := self._decoded(memoryview(data))) is None:
            self.log_info('the input holds no element')
            return None
        if problems := decoding.problems():
            self._report(problems)
        return self.to_json(plain(decoding.value))

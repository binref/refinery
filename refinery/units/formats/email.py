from __future__ import annotations

import codecs
import email.utils
import re

from email.message import Message
from email.parser import BytesParser
from email.policy import Compat32
from typing import TYPE_CHECKING, Iterable

from refinery.lib import json
from refinery.lib.id import guess_text_encoding, is_likely_email
from refinery.lib.mime import file_extension
from refinery.lib.types import asbuffer, isbuffer
from refinery.units.formats import PathExtractorUnit, UnpackResult
from refinery.units.pattern.mimewords import mimewords

if TYPE_CHECKING:
    from refinery.lib.outlook import MsgAttachment, MsgFile

CDFv2_MARKER = B'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1'

_FIRST_LINE = re.compile(BR'From |[!-9;-~]+:')


def _extends_ascii(codec: str) -> bool:
    return 'From:'.encode(codec) == B'From:'


def _encodes_ideographs(codec: str) -> bool:
    try:
        return bool('\N{CJK UNIFIED IDEOGRAPH-4E00}'.encode(codec))
    except UnicodeEncodeError:
        return False


class RawHeaders(Compat32):
    """
    A policy for parsing messages from bytes. Header values keep the escaped form that 8-bit bytes
    have in the parsed lines, so that a multipart boundary with such bytes matches its delimiters.
    """
    def header_fetch_parse(self, name: str, value: str) -> str:
        return value


class DecodedHeaders(Compat32):
    """
    A policy for messages parsed from bytes which decodes 8-bit header values with a given codec.
    """
    codec: str

    def __init__(self, codec: str):
        super().__init__()
        object.__setattr__(self, 'codec', codec)

    def header_fetch_parse(self, name: str, value: str) -> str:
        return value.encode('ascii', 'surrogateescape').decode(self.codec, 'replace')


class xtmail(PathExtractorUnit):
    """
    Extract files and body from EMail messages. The unit supports both the Outlook message format
    and regular MIME documents.
    """
    def _get_headparts(self, head: Iterable[tuple[str, str]]):
        def normalize_spaces(value: str):
            return ''.join(re.sub(R'\A\s+', '\x20', t) for t in value.splitlines(False))

        _headers: dict[str, list[str]] = {}
        for key, value in head:
            _headers.setdefault(key, []).append(mimewords.convert(normalize_spaces(value)))
        headers = {
            key: value[0] if len(value) == 1 else [t for t in value if t]
            for key, value in _headers.items()}

        yield UnpackResult('headers.txt',
            lambda h=head: '\n'.join(F'{k}: {v}' for k, v in h).encode(self.codec))

        received = []

        for recv in _headers.get('Received', []):
            if not recv:
                continue
            if not recv.startswith('from '):
                received = None
                break
            recv = recv[5:]
            src, _, rest = recv.partition(' by ')
            dst, _, rest = rest.partition(' with ')
            received.append({
                'Source': src.partition('\x20')[0],
                'Target': dst.partition('\x20')[0],
            })

        if received:
            received.reverse()
            headers['ReceivedTrace'] = received

        yield UnpackResult('headers.json', lambda jsn=headers: json.dumps(jsn))

    @classmethod
    def _walk_attachments(cls, msg: MsgFile) -> Iterable[MsgAttachment]:
        """
        Iterates the attachments of the given message and, after each attached message, its own
        attachments.
        """
        from refinery.lib.outlook import MsgFile
        for attachment in msg.attachments:
            yield attachment
            if isinstance(ad := attachment.data, MsgFile):
                yield from cls._walk_attachments(ad)

    def _get_parts_outlook(self, data):
        from refinery.lib.outlook import MsgFile

        def make_message(name, msg: MsgFile):
            if msg.html_body is not None:
                yield UnpackResult(F'{name}.htm', msg.html_body)
            if msg.body is not None:
                yield UnpackResult(F'{name}.txt', msg.body.encode(self.codec))
            if msg.rtf_body is not None:
                yield UnpackResult(F'{name}.rtf', msg.rtf_body)

        msg = MsgFile(data)
        header = dict(msg.header.items()) if msg.header else {}

        mc = msg.message_class
        if mc:
            header['X-Message-Class'] = mc

        if x := msg.date:
            header['Date'] = email.utils.format_datetime(x)
        if x := msg.sender:
            header['From'] = x
        if x := msg.to:
            header['To'] = x
        if x := msg.cc:
            header['Cc'] = x
        if x := msg.bcc:
            header['Bcc'] = x
        if x := msg.message_id:
            header['Message-Id'] = x
        if x := msg.subject:
            header['Subject'] = x

        for key, val in list(header.items()):
            if val := val.strip().replace('\0', ''):
                header[key] = val
            else:
                del header[key]

        yield from self._get_headparts(header.items())
        yield from make_message('body', msg)

        item = {}
        mc = msg.message_class or ''
        if 'CONTACT' in mc:
            item['name'] = msg.display_name
            item['company'] = msg.company
            item['title'] = msg.job_title
            phone = {}
            if hp := msg.home_phone:
                phone.update(home=hp)
            if bp := msg.business_phone:
                phone.update(business=bp)
            if mp := msg.mobile_phone:
                phone.update(mobile=mp)
            if phone:
                item['phone'] = phone
        elif 'APPOINTMENT' in mc or 'MEETING' in mc or 'SCHEDULE' in mc:
            if x := msg.start_time:
                item['start'] = x.isoformat(' ', 'seconds')
            if x := msg.end_time:
                item['end'] = x.isoformat(' ', 'seconds')
            if x := msg.location:
                item['location'] = x
        if item:
            yield UnpackResult(F'{mc.lower()}.json', json.dumps(item))

        msgcount = 0

        for attachment in self._walk_attachments(msg):
            if isinstance(ad := attachment.data, MsgFile):
                msgcount += 1
                yield from make_message(
                    F'attachments/msg_{msgcount:d}', ad)
                continue
            if not isbuffer(attachment.data):
                self.log_warn('unknown attachment type, please report this!')
                continue
            path = attachment.long_filename or attachment.short_filename or 'unnamed'
            path = path.rstrip('\0')
            yield UnpackResult(F'attachments/{path}', ad)

    @staticmethod
    def _replace_surrogates(text: str) -> str:
        """
        Puts the replacement character in place of each surrogate that is not part of a pair. Such
        text cannot be encoded, and the path of an extracted item has to be.
        """
        return text.encode('utf-16', 'surrogatepass').decode('utf-16', 'replace')

    @PathExtractorUnit.Requires('chardet', 1)
    def _chardet():
        import chardet
        return chardet

    def _detect_codec(self, data: bytes | bytearray) -> str | None:
        """
        Returns the name of a codec that decodes all of the given data as text. The result is `None`
        if there is no such codec.
        """
        def candidates():
            yield 'ascii'
            yield 'utf8'
            if codec := self._chardet.detect(data)['encoding']:
                yield codec
        for codec in candidates():
            try:
                data.decode(codec)
            except (LookupError, UnicodeDecodeError):
                continue
            else:
                return codec
        return None

    def _normalize_encoding(self, data: bytes | bytearray) -> bytes | bytearray:
        """
        Converts a message that was saved in an encoding like UTF-16, which does not extend ASCII,
        to UTF-8. The bytes of any other message remain the same, except that a byte order mark is
        removed.
        """
        if data.startswith(codecs.BOM_UTF8):
            data = data[len(codecs.BOM_UTF8):]
        if _FIRST_LINE.match(data):
            return data
        if (text := guess_text_encoding(data)) and text.step > 1:
            codec = text.codec
            data = data[text.bom:]
        elif (codec := self._detect_codec(data)) is None:
            raise ValueError('This is not a plaintext email message.')
        elif _extends_ascii(codec):
            return data
        return data.decode(codec, 'replace').encode('utf8')

    def _detect_header_codec(self, data: bytes | bytearray, msg: Message) -> str:
        """
        Returns the name of the codec for all 8-bit header values of the given message, including
        those of its parts. Header values that are valid UTF-8 are considered to be UTF-8, even if
        the message as a whole is not. The exception is a message in an East Asian charset: A pair
        of bytes that encodes one of its characters can also be a character in UTF-8, but only one
        that takes no more than two bytes.
        """
        values = '\n'.join(
            value for part in msg.walk() for value in part.values()
        ).encode('ascii', 'surrogateescape')
        values_codec = self._detect_codec(values)
        if values_codec == 'ascii':
            return values_codec
        message_codec = self._detect_codec(data)
        if values_codec == 'utf8':
            east_asian = message_codec and _encodes_ideographs(message_codec)
            if not east_asian or max(values) >= 0xE0:
                return values_codec
        for codec in (message_codec, values_codec):
            if codec and _extends_ascii(codec):
                return codec
        return 'ascii'

    def _get_parts_regular(self, data: bytes | bytearray):
        data = self._normalize_encoding(data)
        msg = BytesParser(policy=RawHeaders()).parsebytes(data)
        decoded_headers = DecodedHeaders(self._detect_header_codec(data, msg))
        for part in msg.walk():
            part.policy = decoded_headers

        yield from self._get_headparts(msg.items())

        for k, part in enumerate(msg.walk()):
            path = part.get_filename()
            error_message = None
            result = None
            if path is None:
                extension = file_extension(part.get_content_type(), 'txt')
                path = F'body.{extension}'
            else:
                path = self._replace_surrogates(mimewords.convert(path))
                path = F'attachments/{path}'
            try:
                payload = part.get_payload(decode=True)
                if payload is None or isinstance(payload, bytes):
                    result = payload
                else:
                    raise TypeError
            except Exception as E:
                try:
                    payload = part.get_payload(decode=False)
                except Exception as E:
                    error_message = str(E)
                else:
                    from refinery.units.pattern.carve import carve
                    self.log_warn(F'manually decoding part {k}, data might be corrupted: {path}')
                    if isinstance(payload, str):
                        payload = payload.encode('latin1')
                    if payload := asbuffer(payload):
                        with payload | carve('b64', stripspace=True, single=True, decode=True) as decoded:
                            result = next(decoded, None)
                    if result is None:
                        error_message = str(E)
            if not result:
                if error_message is not None:
                    self.log_warn(F'could not get content of message part {k}: {error_message!s}')
                continue
            yield UnpackResult(path, result)

    def unpack(self, data):
        if data[:len(CDFv2_MARKER)] == CDFv2_MARKER:
            yield from self._get_parts_outlook(data)
        else:
            yield from self._get_parts_regular(data)

    @classmethod
    def handles(cls, data) -> bool:
        return is_likely_email(data)

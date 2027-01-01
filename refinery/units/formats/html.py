from __future__ import annotations

from html.parser import HTMLParser
from io import StringIO

from refinery.lib.id import is_likely_htm
from refinery.lib.meta import metavars
from refinery.lib.types import Param
from refinery.lib.xml import XMLNodeBase
from refinery.units.formats import Arg, UnpackResult, XMLToPathExtractorUnit

_HTML_DATA_ROOT_TAG = 'html'


class HTMLNode(XMLNodeBase):
    __slots__ = 'indent',
    indent: str

    @property
    def textual(self) -> bool:
        return self.tag is None

    @property
    def root(self) -> bool:
        return self.tag == _HTML_DATA_ROOT_TAG

    def recover(self, inner=True) -> str:
        with StringIO() as stream:
            if not inner:
                stream.write(self.content)
            for child in self.children:
                child: HTMLNode
                stream.write(child.recover(False))
            if not inner and self.tag and not self.empty:
                stream.write(F'</{self.tag}>')
            return stream.getvalue()


class HTMLTreeParser(HTMLParser):

    _SELF_CLOSING_TAGS = {
        'area',
        'base',
        'br',
        'col',
        'embed',
        'hr',
        'img',
        'input',
        'link',
        'meta',
        'param',
        'source',
        'track',
        'wbr',
    }

    tos: HTMLNode
    root: HTMLNode

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.root = self.tos = HTMLNode(_HTML_DATA_ROOT_TAG)

    def parse_starttag(self, i):
        end = super().parse_starttag(i)
        tag, eq, method = self.lasttag.partition('=')
        if eq != '=':
            return end
        if tag == 'macro' or tag == 'func' and 'exec' in method:
            self.lasttag = tag
            self.set_cdata_mode(tag)
            return end
        else:
            return end

    def _cleanup_self_closing_tags(self):
        while (tag := self.tos.tag) in self._SELF_CLOSING_TAGS:
            if parent := self.tos.parent:
                self.tos = parent
            else:
                raise RuntimeError(F'Unable to traverse up from self-closing tag {tag}.')

    def handle_starttag(self, tag: str, attrs):
        self._cleanup_self_closing_tags()
        tag, _, _ = tag.partition('=')
        node = HTMLNode(tag, None, self.tos, self.get_starttag_text(), attributes={
            key: value for key, value in attrs if key and value})
        node.empty = tag in self._SELF_CLOSING_TAGS
        children = self.tos.children
        previous = children[-1] if children else None
        self.tos = node
        children.append(node)
        if previous is None:
            return
        if previous.tag is not None:
            return
        if (
            self.getpos() == (1, len(previous.content))
            and previous.content.isspace()
        ):
            node.content = previous.content + node.content
            previous.content = ''
            return
        lf = previous.content.rfind('\n') + 1
        if lf <= 0:
            return
        leading_space = previous.content[lf:]
        if not leading_space.isspace():
            return
        node.content = leading_space + node.content
        previous.content = previous.content[:lf]

    def handle_entityref(self, name: str) -> None:
        self._cleanup_self_closing_tags()
        ntt = F'&{name};'
        if self.tos.children:
            last = self.tos.children[-1]
            if last.textual:
                last.content += ntt
                return
        self.tos.children.append(HTMLNode(None, None, self.tos, ntt))

    def handle_charref(self, name: str) -> None:
        self.handle_entityref(F'#{name}')

    def handle_startendtag(self, tag: str, attrs) -> None:
        self.handle_starttag(tag, attrs)
        self.tos.empty = True
        parent = self.tos.parent
        assert parent is not None
        self.tos = parent

    def handle_endtag(self, tag: str):
        cursor = self.tos
        while cursor.parent and cursor.tag != tag:
            if cursor.tag not in self._SELF_CLOSING_TAGS:
                xthtml.log_info(F'skipping unclosed tag: {cursor.tag}')
            cursor = cursor.parent
        if not cursor.parent:
            xthtml.log_warn(F'ignoring closing tag that never opened: {tag}')
            return
        self.tos = cursor.parent

    def handle_data(self, data):
        self._cleanup_self_closing_tags()
        self.tos.children.append(HTMLNode(None, None, self.tos, data))


class xthtml(XMLToPathExtractorUnit):
    """
    Extract contents of HTML elements by tag hierarchy path.

    The unit processes an HTML document and extracts the contents of all elements in the DOM of the
    given tag. The main purpose is to extract scripts from HTML documents.

    Elements of the same kind that have the same parent are numbered: The cells in the second row of
    a table have the paths `table/tr/2/td/1`, `table/tr/2/td/2`, and so on. A pattern can leave out
    numbers, starting with the last one: The pattern `tr/2/td` selects every cell in the second row,
    and `tr/td` selects every cell in every row.
    """
    def __init__(
        self, *paths,
        outer: Param[bool, Arg.Switch('-o', help='Include the HTML tags for an extracted element.')] = False,
        attributes: Param[bool, Arg.Switch('-a', help='Populate chunk metadata with HTML tag attributes.')] = False,
        **keywords,
    ):
        keywords.update(format='{tag}')
        super().__init__(*paths, outer=outer, attributes=attributes, **keywords)

    def unpack(self, data):
        try:
            text = data.decode(self.codec)
        except UnicodeDecodeError:
            text = data.decode('latin1')

        html = HTMLTreeParser()
        html.feed(text)
        root = html.tos

        while root.parent:
            self.log_info(F'tag was not closed: {root.tag}')
            root = root.parent

        while len(children := [
            child for child in root.children if not child.textual or child.content.strip()
        ]) == 1:
            child, = children
            if child.tag != root.tag:
                break
            root = child

        for node, path, base in self._elements(metavars(data), root):
            def extract(node: HTMLNode = node):
                return node.recover(inner=node.root or not self.args.outer).encode(self.codec)
            meta = node.attributes if self.args.attributes else {}
            yield UnpackResult(path, extract, base, **meta)

    @classmethod
    def handles(cls, data):
        return is_likely_htm(data)

from refinery.lib.shared import dependency
from refinery.lib.tools import NoLogging


@dependency('smda<2.0', 3)
def smda():
    import datetime
    datetime.UTC = datetime.timezone.utc
    with NoLogging():
        import smda
        import smda.Disassembler
        import smda.DisassemblyResult
        return smda

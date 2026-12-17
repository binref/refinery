from refinery.lib.shared import dependency


@dependency('orjson', 1, disabled=True)
def orjson():
    import orjson
    return orjson

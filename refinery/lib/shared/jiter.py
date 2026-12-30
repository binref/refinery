from refinery.lib.shared import dependency


@dependency('jiter>=0.21', 1)
def jiter():
    import jiter
    if not hasattr(jiter, 'to_json'):
        raise ImportError('The installed version of jiter cannot write JSON.')
    return jiter

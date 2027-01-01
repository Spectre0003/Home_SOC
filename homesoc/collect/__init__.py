"""Log collection stages."""


class CollectionError(Exception):
    """
    A source could not be collected from.

    Never raised because there was nothing new: that is normal, and the
    difference is the whole point.
    """

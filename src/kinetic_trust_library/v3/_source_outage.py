"""Turn an unexpected source failure into one recorded, restrictive outcome.

KTP-CORE 6.8 resolves an unavailable input restrictively and requires a record
of it. A connection or storage error raised by an installed adapter is such an
input. A ``ValidationError`` is different: it reports contradictory evidence or
a wrong installation, so it still reaches the caller.
"""
import logging

from kinetic_trust_library.errors import ValidationError

_LOG = logging.getLogger("kinetic_trust_library.v3")


def note_outage(name, error):
    """Log an outage by type only. Its message may quote private evidence."""
    _LOG.warning("%s source is unavailable: %s", name, type(error).__name__)


def consult(name, call, /, *args, _declared=(), **facts):
    """Return the source's answer, or None after an outage.

    ``_declared`` lists failures the caller's adapter contract already defines.
    """
    try:
        return call(*args, **facts)
    except (ValidationError, *_declared):
        raise
    except Exception as error:
        note_outage(name, error)
        return None

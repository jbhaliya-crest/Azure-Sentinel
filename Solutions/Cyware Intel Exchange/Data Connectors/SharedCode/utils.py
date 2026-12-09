"""Common helper functions for the Cyware Intel Exchange integration."""

import time
from SharedCode.cyware_ctix_exceptions import CywareIntelExchangeTimeoutException


def ensure_time_left(deadline, seconds_needed):
    """Stop before a request or retry wait that would run past the function's execution limit.

    Args:
        deadline (float|None): Unix time by which the function must stop; None disables the check.
        seconds_needed (float): Time the next request or wait can take.

    Raises:
        CywareIntelExchangeTimeoutException: If the next step could end after the deadline.
    """
    if deadline and time.time() + seconds_needed > deadline:
        raise CywareIntelExchangeTimeoutException(
            "Not enough time left for the next step ({} seconds) before the execution limit".format(
                int(seconds_needed)
            )
        )

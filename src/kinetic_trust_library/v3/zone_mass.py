"""The Mass Ceiling that every zone defines (KTP-ENFORCE, Mass Ceiling).

The RFC's deployment profile has no field for it and is closed, so it is a
separate installed setting. The RFC only recommends values by zone type.
This package never assumes one.
"""
from dataclasses import dataclass

from kinetic_trust_library._decimal import DecimalLike, as_decimal
from kinetic_trust_library.errors import ValidationError

# The ceiling name under which a proof carries its zone's Mass Ceiling.
ZONE_MASS_CEILING = "zone_mass"


@dataclass(frozen=True, slots=True)
class InstalledZoneMassCeiling:
    """The most E_base that one agent may hold in this zone."""

    zone_id: str
    ceiling: DecimalLike

    def __post_init__(self):
        if type(self.zone_id) is not str or not self.zone_id:
            raise ValidationError("a Mass Ceiling names its zone")
        object.__setattr__(self, "ceiling", as_decimal(self.ceiling, name="zone Mass Ceiling", minimum=0, maximum=100))


__all__ = ("InstalledZoneMassCeiling", "ZONE_MASS_CEILING")

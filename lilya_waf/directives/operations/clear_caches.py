import sys
from typing import TYPE_CHECKING, cast

import edgy
from lilya.cli.decorator import directive
from sayer import command

from lilya_waf.misc import lilya_waf_registry

if TYPE_CHECKING:
    from lilya_waf.edgy.models import WafRule


@directive(display_in_cli=True)
@command
async def clear_caches() -> None:
    """Clear lilya-waf caches."""
    registry = lilya_waf_registry.get(None)
    if registry is not None:
        with edgy.monkay.with_instance(edgy.Instance(registry=registry)):
            async with registry:
                Rule = cast("type[WafRule]", registry.get_model("WafRule"))
                await Rule.clear_rules_cache(clear_caches=True)
    else:
        print("No registry found.", file=sys.stderr)
        sys.exit(1)

from typing import TYPE_CHECKING, cast

from .middleware import asgi_wrap, management

if TYPE_CHECKING:
    from lilya.types import ASGIApp


def for_migrations() -> ASGIApp:
    import edgy
    from lilya.apps import Include, Lilya

    app = management()
    routes = [
        Include(
            "",
            app=app,
        ),
    ]
    app = Lilya(routes=routes)
    decorator = asgi_wrap(db="sqlite:///test_db.sqlite3")
    app = decorator(app)
    if not edgy.monkay.instance:
        edgy.monkay.set_instance(edgy.Instance(registry=cast(edgy.Registry, decorator.registry)))
    return app


app = for_migrations()

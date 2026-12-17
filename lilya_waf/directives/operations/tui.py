from __future__ import annotations

import sys
from typing import TYPE_CHECKING, cast

import edgy
from lilya.cli.decorator import directive
from rich.text import Text
from sayer import command
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.reactive import reactive
from textual.screen import Screen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    TabbedContent,
    TabPane,
    TextArea,
)

from lilya_waf.misc import lilya_waf_registry

if TYPE_CHECKING:
    from lilya_waf.edgy.models import WafRule


class DBFooterMixin:
    app: LilyaWafApp

    def compose(self) -> ComposeResult:
        yield Label(f"DB: {self.app.selected_registry.database.url}")
        yield Footer()


class RatelimitScreen(DBFooterMixin, Screen):
    selected_ratelimit: int

    def compose(self) -> ComposeResult:
        yield Header()


class SaveScreen(Screen):
    pass


class RuleScreen(DBFooterMixin, Screen):
    selected_rule: str = ""
    BINDINGS = [
        ("escape", "request_back", "Pop screen"),
        Binding(key="ctrl+s", action="save", show=False),
    ]
    dirty = reactive(False)

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal():
            yield Label("Name")
            yield Input()
        with Horizontal():
            yield Label("Active")
            yield Checkbox()
        with Horizontal():
            yield Label("Note")
            yield TextArea()
        yield Button(Text("Save"))
        with TabbedContent():
            with TabPane("Ratelimits"):
                yield DataTable()
                yield Button(Text("Add new"))
            with TabPane("Networks"):
                yield DataTable()
                yield Button(Text("Add new"))
            with TabPane("Paths"):
                yield DataTable()
                yield Button(Text("Add new"))

    async def action_save(self) -> None:
        if not self.dirty:
            return

    def watch_dirty(self, old_dirty: bool, new_dirty: bool) -> None:
        self.app.refresh_bindings()

    async def action_request_back(self) -> None:
        if self.dirty:
            await self.app.push_screen_wait(SaveScreen())
        else:
            self.app.action_request_back()

    def on_mount(self) -> None:
        if self.selected_rule:
            self.title = f"Rule: {self.selected_rule}"
        else:
            self.title = "New Rule"

        for table in self.query(DataTable):
            table.clear()
            table.cursor_type = "row"

    def reload(self) -> None:
        for table in self.query(DataTable):
            table.clear()
            table.loading = True
        self.load_data(table)

    @work
    async def load_data(self, data_table: DataTable) -> None:
        table = self.query_one(DataTable)

        Rule = cast("type[WafRule]", self.app.selected_registry.get_model("WafRule"))
        try:
            rule = await Rule.query.get(name=self.selected_rule)
        except Exception:
            self.app.pop_screen()
            return
        for name in await rule.networks.values_list(
            "name",
        ):
            table.add_row(name, key=name)
        data_table.loading = False


class RulesScreen(DBFooterMixin, Screen):
    BINDINGS = [("r", "reload", "Reload")]

    def compose(self) -> ComposeResult:
        yield Header()
        table = DataTable(cursor_type="row")
        table.add_columns(Text("Active"), Text("Name"), Text("Note"))
        yield table
        yield Button(Text("Add new"))
        yield from super().compose()

    def on_mount(self) -> None:
        self.title = "Rules"
        table = self.query_one(DataTable)
        table.loading = True
        self.load_data(table)

    def action_reload(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        table.loading = True
        self.load_data(table)

    @on(DataTable.RowSelected)
    def select_rule(self, message: DataTable.RowSelected) -> None:
        screen = RuleScreen()
        screen.selected_rule = cast(str, message.row_key.value)
        self.app.push_screen(screen)

    @on(Button.Pressed)
    def create_rule(self, message: Button.Pressed) -> None:
        screen = RuleScreen()
        self.app.push_screen(screen)

    @work
    async def load_data(self, data_table: DataTable) -> None:
        table = self.query_one(DataTable)

        Rule = cast("type[WafRule]", self.app.selected_registry.get_model("WafRule"))
        for data in await Rule.query.distinct().values(fields=("is_active", "name", "note")):
            table.add_row(
                "X" if data["is_active"] else "", data["name"], data["note"], key=data["name"]
            )
        data_table.loading = False


class LilyaWafApp(App):
    BINDINGS = [("escape", "app.request_back", "Pop screen")]
    selected_registry: edgy.Registry
    initial_selected_rule: str

    def on_mount(self) -> None:
        self.push_screen(RulesScreen())
        if self.initial_selected_rule:
            subscreen = RuleScreen()
            subscreen.selected_rule = self.initial_selected_rule
            self.push_screen(subscreen)

    def action_request_back(self) -> None:
        length = len(self.get_screen_stack())
        if length >= 3:
            self.pop_screen()
        else:
            self.exit()


@directive(display_in_cli=True)
@command
async def tui(rule: str = "") -> None:
    """Tui for managing rules."""

    registry = lilya_waf_registry.get(None)
    if registry is not None:
        with edgy.monkay.with_instance(edgy.Instance(registry=registry)):
            async with registry:
                app = LilyaWafApp()
                app.selected_registry = registry
                app.initial_selected_rule = rule
                await app.run_async()

    else:
        print("No registry found.", file=sys.stderr)
        sys.exit(1)

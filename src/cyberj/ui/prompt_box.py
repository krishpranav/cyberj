"""Claude Code-style rounded input box, pinned at the bottom of the transcript."""

from __future__ import annotations

from prompt_toolkit import Application
from prompt_toolkit.buffer import Buffer
from prompt_toolkit.history import InMemoryHistory
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import HSplit, Layout, VSplit, Window
from prompt_toolkit.layout.controls import BufferControl, FormattedTextControl
from prompt_toolkit.styles import Style

from cyberj.ui.theme import DEFAULT_THEME, Theme, get_theme

_HINT = "  /help  ·  /quit  ·  ctrl+c to exit"


def build_border(columns: int, *, top: bool) -> str:
    """A rounded horizontal border sized to the terminal width."""
    width = max(2, columns)
    left, right = ("╭", "╮") if top else ("╰", "╯")
    return left + "─" * (width - 2) + right


def _columns() -> int:  # pragma: no cover - depends on a live terminal
    from prompt_toolkit.application.current import get_app

    try:
        return get_app().output.get_size().columns
    except Exception:  # noqa: BLE001 - fall back to a default width
        return 80


class PromptBox:
    """A bordered input with history. ``ask()`` returns the line, or None to quit."""

    def __init__(self, theme: Theme | None = None) -> None:
        self._history = InMemoryHistory()
        self._theme = theme or get_theme(DEFAULT_THEME)
        self._style = Style.from_dict(
            {
                "box": self._theme.accent,
                "prompt": f"{self._theme.accent} bold",
                "hint": self._theme.hint,
            }
        )

    def ask(self) -> str | None:  # pragma: no cover - interactive, needs a TTY
        buffer = Buffer(history=self._history, multiline=False)
        bindings = KeyBindings()

        @bindings.add("enter")
        def _accept(event) -> None:
            event.app.exit(result=buffer.text)

        @bindings.add("c-c")
        @bindings.add("c-d")
        def _quit(event) -> None:
            event.app.exit(result=None)

        buffer_window = Window(BufferControl(buffer=buffer), height=1)
        body = VSplit(
            [
                Window(width=4, content=FormattedTextControl([("class:prompt", "│ › ")])),
                buffer_window,
                Window(width=2, content=FormattedTextControl([("class:box", " │")])),
            ]
        )
        root = HSplit(
            [
                Window(
                    height=1,
                    content=FormattedTextControl(
                        lambda: [("class:box", build_border(_columns(), top=True))]
                    ),
                ),
                body,
                Window(
                    height=1,
                    content=FormattedTextControl(
                        lambda: [("class:box", build_border(_columns(), top=False))]
                    ),
                ),
                Window(height=1, content=FormattedTextControl([("class:hint", _HINT)])),
            ]
        )
        app = Application(
            layout=Layout(root, focused_element=buffer_window),
            key_bindings=bindings,
            style=self._style,
            full_screen=False,
        )
        return app.run()

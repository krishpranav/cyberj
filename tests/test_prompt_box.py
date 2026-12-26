import pytest

from cyberj.ui.prompt_box import build_border

pytestmark = pytest.mark.unit


def test_border_top():
    border = build_border(10, top=True)
    assert border.startswith("╭") and border.endswith("╮") and len(border) == 10


def test_border_bottom():
    border = build_border(10, top=False)
    assert border.startswith("╰") and border.endswith("╯")


def test_border_minimum_width():
    assert build_border(1, top=True) == "╭╮"

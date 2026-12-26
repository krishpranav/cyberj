import pytest

from cyberj.models.demo import DemoModel
from cyberj.models.ollama import OllamaModel, _model_names

pytestmark = pytest.mark.unit


class _Fn:
    def __init__(self, name, args):
        self.name = name
        self.arguments = args


class _TC:
    def __init__(self, name, args):
        self.function = _Fn(name, args)


class _Msg:
    def __init__(self, content, tcs):
        self.content = content
        self.tool_calls = tcs


class _Resp:
    def __init__(self, msg):
        self.message = msg


class _Client:
    def __init__(self, resp=None, models=None):
        self._resp = resp
        self._models = models or []

    def chat(self, model, messages, tools):
        return self._resp

    def list(self):
        return {"models": [{"model": m} for m in self._models]}


def _model(client):
    instance = OllamaModel.__new__(OllamaModel)
    instance._model = "qwen2.5:3b-instruct"
    instance._client = client
    return instance


def test_demo_model():
    response = DemoModel().chat([{"role": "user", "content": "hi"}], [])
    assert "Demo mode" in response.content and response.tool_calls == ()


def test_ollama_parses_dict_arguments():
    model = _model(_Client(_Resp(_Msg("thinking", [_TC("nmap_scan", {"target": "10.0.0.5"})]))))
    out = model.chat([], [])
    assert out.content == "thinking"
    assert out.tool_calls[0].name == "nmap_scan"
    assert out.tool_calls[0].arguments == {"target": "10.0.0.5"}


def test_ollama_parses_string_arguments():
    model = _model(_Client(_Resp(_Msg("", [_TC("x", '{"target":"10.0.0.5"}')]))))
    assert model.chat([], []).tool_calls[0].arguments == {"target": "10.0.0.5"}


def test_ollama_bad_string_arguments_become_empty():
    model = _model(_Client(_Resp(_Msg("", [_TC("x", "not json")]))))
    assert model.chat([], []).tool_calls[0].arguments == {}


def test_ensure_ready_true():
    ok, _msg = _model(_Client(models=["qwen2.5:3b-instruct"])).ensure_ready()
    assert ok


def test_ensure_ready_missing_model():
    ok, msg = _model(_Client(models=["other-model"])).ensure_ready()
    assert not ok and "not pulled" in msg


def test_ensure_ready_connection_error():
    class Boom:
        def list(self):
            raise RuntimeError("down")

    ok, msg = _model(Boom()).ensure_ready()
    assert not ok and "Cannot reach" in msg


def test_model_names_helper_mixed_keys():
    assert _model_names({"models": [{"model": "a"}, {"name": "b"}]}) == {"a", "b"}

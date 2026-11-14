from it_agent.gate import Tier, ToolRegistry

registry = ToolRegistry()


@registry.register("hello", Tier.OBSERVE, "Smoke-test tool: proves the gate, scope and audit path.")
def hello(target: str, **_: object) -> str:
    return f"hello from the gate, target={target}"

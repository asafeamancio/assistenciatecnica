"""
SuaAssistência — Fixtures de Teste
"""

import pytest


@pytest.fixture
def anyio_backend():
    return "asyncio"

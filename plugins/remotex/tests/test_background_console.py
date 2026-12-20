import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import execution
import remotex_core
import secure_paths
import task_manager
import web_adapter


@pytest.mark.parametrize(
    ("module", "invoke"),
    [
        (secure_paths, lambda: secure_paths._run_windows_powershell("Write-Output ok")),
        (remotex_core, lambda: remotex_core.run_process(["fixture"], timeout=1)),
        (execution, lambda: execution.terminate_tree(SimpleNamespace(pid=123, poll=lambda: None))),
        (task_manager, lambda: task_manager._kill_pid_tree(123)),
        (web_adapter, web_adapter._node),
    ],
)
def test_windows_background_helpers_do_not_create_a_console(monkeypatch, module, invoke):
    monkeypatch.setattr(module, "os", SimpleNamespace(name="nt", environ=os.environ))
    monkeypatch.setattr(subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    monkeypatch.setattr(remotex_core, "find_executable", lambda name: name)
    monkeypatch.setattr(task_manager, "_pid_running", lambda pid: True)
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout="v24.0.0", stderr=""))
    monkeypatch.setattr(subprocess, "run", run)

    invoke()

    assert run.call_args.kwargs.get("creationflags", 0) & subprocess.CREATE_NO_WINDOW


@pytest.mark.skipif(os.name != "nt", reason="Windows console behavior")
@pytest.mark.parametrize("run_process", [remotex_core.run_process, execution.run_process])
def test_windows_background_process_has_no_console(run_process):
    result = run_process(
        [sys.executable, "-c", "import ctypes; print(bool(ctypes.windll.kernel32.GetConsoleWindow()))"],
        timeout=10,
    )
    assert result["returncode"] == 0
    assert result["stdout"].strip() == "False"

"""Run the verified standalone Windows package at sign-in without admin privileges."""
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import sys
import time


def supervise(root):
    runtime, state = root / "runtime", root / "state"
    sys.path.insert(0, str(runtime / "scripts"))
    from ledger import single_writer

    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    api.CreateEventW.restype = wintypes.HANDLE
    api.CloseHandle.argtypes = api.SetEvent.argtypes = [wintypes.HANDLE]
    api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    api.WaitForSingleObject.restype = wintypes.DWORD
    pause = state / "pause"
    cmd = [str(runtime / "python/python.exe"), "-I", "-B", str(runtime / "scripts/agent.py"),
           "run", "--state", str(state)]
    with single_writer(root / "supervisor"):
        while not pause.exists():
            with ExitStack() as stack:
                handles = []
                for manual in (True, False):
                    handle = api.CreateEventW(None, manual, False, None)
                    if not handle:
                        raise ctypes.WinError(ctypes.get_last_error())
                    stack.callback(api.CloseHandle, handle)
                    os.set_handle_inheritable(handle, True)
                    handles.append(handle)
                stop, progress = handles
                start = subprocess.STARTUPINFO()
                start.lpAttributeList = {"handle_list": handles}
                env = dict(os.environ, PAM_STOP_HANDLE=str(stop), PAM_HEALTH_HANDLE=str(progress))
                with subprocess.Popen(cmd, cwd=runtime, env=env, startupinfo=start,
                                      creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
                    last = time.monotonic()
                    while child.poll() is None:
                        result = api.WaitForSingleObject(progress, 1000)
                        if result == 0:
                            last = time.monotonic()
                        if pause.exists() or result not in (0, 258) or time.monotonic() - last > 60:
                            api.SetEvent(stop)
                            try:
                                child.wait(timeout=15)
                            except subprocess.TimeoutExpired:
                                # Only our own unresponsive child. Never target a sampled PID.
                                child.terminate()
                            break
            for _ in range(15):
                if pause.exists():
                    return
                time.sleep(1)


if __name__ == "__main__":
    supervise(Path(__file__).resolve().parent)

r"""#359: a recursive delete of a whole Windows drive, a system folder or a user's
home by its Windows path asks, through cmd, PowerShell and rm (Git Bash, WSL).
The commands are only strings here. The answers must not depend on the host OS.
"""

from __future__ import annotations

import pytest

from agentwatch import guard

R = guard.REASONS
LETTERS = ("C:", "c:", "D:", "z:")
SYSTEM = ("Users", "Windows", "WINDOWS", "Program Files", "Program Files (x86)", "ProgramData")
DELETERS = ("rd /s /q {}", "rmdir /s /q {}", "RD /S /Q {}", "rd/s/q {}", "del /s /q {}",
            "erase /f /s {}", "Remove-Item -Recurse -Force {}", "remove-item {} -r -fo",
            "Remove-Item -Path {} -Rec", "Remove-Item -LiteralPath:{} -Recurse:$true",
            "ri -r -fo {}", "rm -r -fo {}", "rm -Recurse -Force {}", "del {} -Recurse",
            "cmd /c rd /s /q {}", "cmd.exe //c rd //s //q {}", "sudo rm -rf {}",
            "powershell -Command Remove-Item -Recurse -Force {}",
            "pwsh -NoProfile -c 'Remove-Item -Recurse -Force {}'", "cd x && rd /s /q {}")


def ask(command: str) -> str | None:
    return guard.check("Bash", {"command": command}, cwd="/home/u/proj")


@pytest.mark.parametrize("form", DELETERS)
def test_drive_roots_ask(form):
    for d in LETTERS:
        for root in ("\\", "/", "\\*", "/*", "\\*.*", "/*.*", "\\\\", "\\.\\", "\\x\\.."):
            assert ask(form.format(d + root)) == R["drive"], (form, d + root)
            if "'" not in form:
                assert ask(form.format(f'"{d}{root}"')) == R["drive"], (form, d + root)
    assert ask(form.format("\\\\?\\C:\\")) == R["drive"]


@pytest.mark.parametrize("form", DELETERS)
@pytest.mark.parametrize("name", SYSTEM)
def test_system_folders_ask(form, name):
    quote = '"{}"' if " " in name else "{}"
    for path in (f"C:\\{name}", f"C:/{name}/", f"d:\\{name}\\*", f"C:\\\\{name}"):
        assert ask(form.format(quote.format(path))) == R["drive"], path


@pytest.mark.parametrize("command", [
    "rm -rf C:/", "rm -rf /c/", "rm -rf /c", "rm -rf /C/*", "rm -rf /d/", "rm -fr /mnt/c",
    "sudo rm -rf /mnt/c/", "wsl rm -rf /mnt/c/", "wsl rm -rf /mnt/c/Users", "rm -rf /c/Windows",
    "rm -rf '/c/Program Files'", "rm -rf /cygdrive/c", "rm -r x /mnt/d/*", "rm -rf C:\\\\",
    r"rd /s /q \ ", r"del /s /q \*.*", "rd /s /q %SystemDrive%\\", "rd /s /q %SystemRoot%",
    r"Remove-Item -Recurse $env:SystemDrive\ ", "Remove-Item -Recurse ${env:ProgramFiles(x86)}",
    'rd /s /q "%ProgramFiles%"', r"Remove-Item C:\tmp\x,D:\ -Recurse",
    'cmd /c "rd /s /q C:\\"', 'powershell -Command "Remove-Item -Recurse -Force C:\\"',
    'powershell -Command "& {Remove-Item -Recurse -Force C:\\}"',
    'pwsh -c "& { ri -r -fo C:/ }"', "bash -c 'rm -rf C:/'", "echo C:/ | xargs rm -rf",
    "if true; then rm -rf /c/; fi",
    "rd /s /q build\nrd /s /q C:\\\ndir", "rd /s /q build & rd /s /q C:\\ & dir",
])
def test_other_spellings_ask(command):
    assert ask(command) == R["drive"]


@pytest.mark.parametrize("form", ("rd /s /q {}", "del /s /q {}", "Remove-Item -Recurse {}",
                                  "rm -r {}", "cmd /c rd /s /q {}"))
@pytest.mark.parametrize("home", [
    r"C:\Users\me", "C:/Users/me/", r"c:\users\some.one\*", "%USERPROFILE%", "%UserProfile%\\",
    "$env:USERPROFILE", "$env:USERPROFILE\\", "$HOME", "$HOME\\*", '"%USERPROFILE%"'])
def test_home_asks_as_rm_home(form, home):
    assert ask(form.format(home)) == R["rm_home"]


@pytest.mark.parametrize("command", ["rm -rf /c/Users/me", "rm -rf /mnt/c/Users/me/",
                                     "rm -rf %USERPROFILE%", "Remove-Item ~ -Recurse",
                                     "rm -rf ~"])
def test_home_other_spellings(command):
    assert ask(command) == R["rm_home"]


@pytest.mark.parametrize("command", ["format C:", "format d: /fs:ntfs /q", "format.com C:/",
                                     "cmd /c format C: /y", "Format-Volume -DriveLetter C",
                                     "powershell -c 'Format-Volume -DriveLetter D'"])
def test_format_asks(command):
    assert ask(command) == R["disk"]


@pytest.mark.parametrize("command", [
    "rd /s /q build", r"rd /s /q .\build", r"rd /s /q C:\src\app\node_modules",
    "rd /s /q C:/src/app/node_modules", r"rd /s /q %TEMP%\x", r"rd /s /q C:\src",
    r"rd /s /q C:\Users\me\proj\dist", r"del /s /q C:\Users\me\proj\*.obj",
    r"Remove-Item -Recurse -Force C:\Users\me\proj\dist", r"rd /s /q %USERPROFILE%\proj\dist",
    r"Remove-Item -Recurse $env:USERPROFILE\proj", r"cmd /c rd /s /q C:\src\app\build",
    r"rd /s /q C:\Windows\Temp\x", r"rd /s /q C:\Windows.old", r"rd /s /q C:\UsersX",
    "rm -rf /c/Users/me/proj/build", "rm -rf /mnt/c/Users/me/proj/dist", "rm -rf /c/src",
    "rm -rf /c/build/*", "rm -rf /mnt/c/src/x", "rm -rf /mnt/data", "rm -rf /mnt/data/x",
    "rm -rf c/", "rm -rf ./c", "rm -rf \\c", "rm -f /c/x", "rm /c/x.txt", "ls /c/",
    # Not recursive: files directly in one folder, or an empty folder.
    r"del C:\x.txt", r"del C:\*.*", r"del /q C:\*.*", r"Remove-Item C:\x.txt",
    "rmdir C:/x", r"rd C:\ ", r"rmdir C:\Users",
    # A pattern of files, not everything.
    r"del /s /q C:\*.tmp",
    r"dir /s C:\ ", r"type C:\x.txt", r"copy C:\a C:\b", r"xcopy /s C:\ D:\bak",
    r"Get-ChildItem -Recurse C:\ ", "echo C:/", r"cd C:\ && dir",
    # Named in text, not run.
    r"echo 'rd /s /q C:\'", 'git commit -m "guard: rd /s /q C:\\ asks"',
    'git commit -m "a; rd /s /q C:\\ & del /s C:\\ | x"', r"grep 'rm -rf C:\\' notes.md",
    'python3 -c "print(\\"rd /s /q C:\\\\\\")"', 'gh issue comment 1 -b "Remove-Item -r C:\\ now"',
    "format src", "npm run format", "prettier format c", "black format C:/src",
    "cargo fmt", "clang-format -i C:/src/x.c",
])
def test_ordinary_commands_pass(command):
    assert ask(command) is None


@pytest.mark.parametrize("name", ["nt", "posix"])
def test_same_answer_on_any_host(monkeypatch, name):
    """No environment or os.name is read: a drive path in a Linux log asks too."""
    for var in ("USERPROFILE", "SYSTEMROOT", "SystemDrive"):
        monkeypatch.setenv(var, "D:\\elsewhere")
    monkeypatch.setattr(guard, "_var", lambda n: None)
    got = {}
    with monkeypatch.context() as m:
        m.setattr(guard.os, "name", name)
        for op in ("C:/", "%USERPROFILE%", "%SystemRoot%"):
            guard._st.reset()
            guard._wipes("rd", ["/s", op])
            got[op] = guard._st.wiped
    assert got == {"C:/": "drive", "%USERPROFILE%": "rm_home", "%SystemRoot%": "drive"}
    guard._st.reset()


def test_older_reasons_stay():
    assert ask("rm -rf / C:/") == R["rm_root"]
    assert ask("rm -rf C:/ && git reset --hard") == R["reset_hard"]


def test_in_a_long_command():
    """Over MAX_PARSE chars only the `/` spellings with an rm in them are read."""
    prefix = "; ".join(["echo " + "x" * 1_500] * 14) + "; "
    assert len(prefix) > guard.MAX_PARSE
    assert ask(prefix + "rm -rf C:/") == R["drive"]
    assert ask(prefix + "rmdir /s /q C:/") == R["drive"]

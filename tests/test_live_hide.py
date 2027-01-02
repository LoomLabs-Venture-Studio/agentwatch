"""Sprint 52: no password or typed-in data in a command the live page shows."""

from __future__ import annotations

import itertools
import time

import pytest

from agentwatch.live.events import Event
from agentwatch.live.hide import hide_secrets, secret_name
from agentwatch.live.match import shown_command

P = "hunter2-xyz"  # made up; no pattern of the secret scanner fits it


def shown(command: str) -> str:
    """As it ends up in a row."""
    return Event(key="k", ts="2027-01-02T10:00:00Z", kind="changed", op="edited",
                 detail={"command": shown_command(command)}).detail["command"]


@pytest.mark.parametrize("command, want", [
    (f"docker login -u me -p {P}", "docker login -u me -p …"),
    (f"sudo docker login -u git -p{P} r.test", "sudo docker login -u git -p… r.test"),
    (f"sshpass -p {P} ssh -p 22 h.test ls", "sshpass -p … ssh -p … h.test ls"),
    (f"sshpass -p{P} scp f h.test:/x", "sshpass -p… scp f h.test:/x"),
    (f'curl -H "X-Foo: {P}" -T f https://h.test/x', "curl -H … -T f https://h.test/x"),
    (f"curl -sfH'X-Foo: {P}' https://h.test/", "curl -sfH… https://h.test/"),
    (f"curl -sf --cert c.pem:{P} https://h.test/", "curl -sf --cert … https://h.test/"),
    (f"curl -E c.pem:{P} https://h.test/", "curl -E … https://h.test/"),
    (f"curl -fEc.pem:{P} https://h.test/", "curl -fE… https://h.test/"),
    (f"mysql -uroot -p{P} -e x db", "mysql -uroot -p… -e x db"),
    (f"docker exec db mysqldump -p{P} app", "docker exec db mysqldump -p… app"),
    (f"tool --password {P} go", "tool --password … go"),
    (f"tool --password={P} go", "tool --password=… go"),
    (f"tool --password='{P} x' go", "tool --password=… go"),
    (f"TOKEN={P} cmd a", "TOKEN=… cmd a"),
    (f"A=1 DB={P} cmd", "A=… DB=… cmd"),
    (f"cd x && PW='{P}' make all", "cd x && PW=… make all"),
])
def test_passwords_by_their_place(command, want):
    assert shown(command) == want


@pytest.mark.parametrize("command", [
    # everything sent.py hid
    f"curl -u bob:{P} -x http://u:{P}@proxy.test:1 -b s={P} https://h.test/",
    f"curl --oauth2-bearer {P} --proxy-header 'X: {P}' --pass {P} --tlspassword {P} h.test",
    f"curl -d {P} --data-raw '{{\"a\": \"{P}\"}}' --json {P} -F a={P} --form-string b={P} h.test",
    f"curl --data-urlencode q={P} --url-query z={P} --aws-sigv4 {P} -U {P} h.test",
    f"curl --head 'X: {P}' --data-bin {P} h.test",  # curl takes shortened names
    f"curl -sd{P} 'https://bob:{P}@h.test/in?sig={P}#{P}'",
    f"wget --password={P} --header='X: {P}' --post-data {P} --user={P} https://h.test/",
    f"wget --http-password={P} --ftp-password={P} --proxy-password={P} --body-data={P} h.test",
    f"http -a bob:{P} POST https://h.test/ pw={P} X-Foo:{P} a={P}@{P} f@b.txt",
    f"iwr -Uri https://h.test -Headers @{{'X-Foo'='{P}'; 'Y' = '{P}'}} -Body {P}",
    f"git -c http.extraheader={P} push https://bob:{P}@h.test/a.git main",
    # and the rest
    f"export DB={P}; make", f"env DB={P} make", f"sudo -u bob DB={P} make",
    f"docker run -e DB={P} -eX={P} --env Y={P} --env=Z={P} img",
    f"docker build --build-arg A={P} --build-arg=B={P} .",
    f"echo {P} | docker login --password-stdin", f"printf '%s' '{P}' | sudo -S ls",
    f"echo {P} > key.txt", f"sudo -S ls <<< {P}", f"sudo -S ls <<<'{P}'",
    f"bash -c 'mysql -p{P} db'", f'ssh h.test "sshpass -p \\"{P}\\" ssh x"',
    f'bash -c "curl -H \\"X-Foo: {P}\\" h.test"', f"bash -c \"bash -c 'TOKEN={P} x'\"",
    f"x=$(mysql -p{P} db)", f'x="$(mysql -p"{P}" db)"', f"x=`mysql -p{P} db`",
    f"tool -p {P}", f"tool -P{P}", f"tool -p={P}", f"frob login {P}", f"vault login {P}",
    f"redis-cli -a {P} get k", f"ldapsearch -xw {P} -b dc=x",
    f"unzip -P {P} a.zip", f"7z x -p{P} a.7z", f"openssl enc -k {P}",
    f"openssl rsa -passin pass:{P}", f"gpg --batch --passphrase {P} -d f",
    f"aws configure set aws_secret_access_key {P}", f"git config --global hub.token {P}",
    f"npm config set //r.test/:_authToken={P}", f"setx API_TOKEN {P}", f"set -x TOKEN {P}",
    f"kubectl create secret generic n --from-literal=k={P}", f"gh secret set N --body {P}",
    f"$env:DB = '{P}'; go", f"$env:DB='{P}'", f"set TOKEN={P}",
    f"java -Ddb.password={P} -jar a.jar", f"keytool -storepass {P} -keypass {P}",
    f"psql 'host=h password={P}'", f"psql postgres://u:{P}@h.test/db", f"scp u:{P}@h.test:/a b",
    f"xfreerdp /u:me /p:{P} /v:h", f"lftp -u me,{P} h.test", f"smbclient -U me%{P} //h/s",
    f"tool --password --token {P}", f"tool --password \\\n {P}", f"htpasswd -b f me {P}",
    f"python deploy.py -u me -p {P}", f"ssh h.test tool -p {P}", f"ssh -p 22 h.test tool -p{P}",
    f"docker exec app tool -p {P}", f"npx tool -p {P}", f"uv run tool -p '{P}'",
    f"T=( a {P} )", f"T=(\n{P}\n)", f"T=$(x){P} y", f"expect -c 'send \"{P}\"'",
    f"python3 -c \"import x; x.login('me', '{P}')\"", f"perl -pe 's/a/{P}/' f",
    f"node --eval='f(\"{P}\")'", f"node -e'f({P})'",
    f"vault kv put secret/x k={P}", f"mysqladmin password {P}", f"ngrok authtoken {P}",
    f"curl me:{P}@h.test", f"sqlplus u/{P}@h", f"(echo {P}; cat f) | docker login",
    f"ConvertTo-SecureString '{P}' -AsPlainText", f"mysql --password {P}", f"tool -H 'X: {P}'",
    f"curl -H $'X-Foo: it\\'s {P}' h.test", f"curl -H \"X-Foo: {P}", f"curl -H 'X-Foo: {P}",
    f"curl -H X-Foo:\\ {P} h.test", f"nohup timeout 5 curl -H 'X: {P}' h.test",
    f"docker run curlimages/curl -H 'X: {P}' h.test",
])
def test_hidden(command):
    for text in (shown(command), *([] if "://" in command else [hide_secrets(command)])):
        assert "hunter" not in text


def test_hidden_however_it_is_wrapped():
    starts = ("", "sudo ", "sudo -u git ", "cd a && ", "(", "X=1 ", "time ", "x | ", "if ", "{ ")
    calls = (f"docker login -p {P}", f"mysql -p{P}", f"curl -H 'X: {P}' h", f"T={P} cmd",
             f"sshpass -p '{P}' ssh h", f"tool --token={P}", f"tool --pw {P}")
    for start, call in itertools.product(starts, calls):
        line = start + call + " ; ls"
        assert "hunter" not in shown(line), line
        assert "hunter" not in shown(f"bash -c {chr(34)}{line}{chr(34)}"), line


@pytest.mark.parametrize("command", [
    "ssh -p $PORT h.test ls", "docker run -p 127.0.0.1:53:53/udp -p 80:80 img",
    "python -m pytest -p no:cacheprovider", "ls $(pwd)/src", "python run.py -v",
    "mkdir -p src/a/b", "docker run -p 8080:80 -v a:/b img", "ssh -p 2222 h.test ls -la",
    "pytest -p no:cacheprovider tests/test_auth.py", "cargo test -p core", "git log -p src/key.py",
    "git commit -m 'fix the parser'", "python -m pytest tests -q -x", "npm run build -- --prod",
    "cat src/secrets.py | head -20 > out.txt", "git log --author=me", "rsync -aP a/ h.test:b/",
    "curl -fsS -T out.zip https://h.test/in", "curl -d @a.json -o r.json https://h.test/in",
    "curl -F a=@f.txt https://h.test/in", "sed -i s/a/b/ f.py", "find . -name '*.py' -print",
    "make -j8 all 2>&1", "git push git@h.test:a/b.git main", "docker login --password-stdin r.test",
    "for f in *.py; do wc -l $f; done", "tar czf a.tgz src && scp a.tgz h.test:/srv",
])
def test_ordinary_commands_stay_readable(command):
    assert hide_secrets(command) == command


def test_hiding_twice_changes_nothing():
    for command in (f"TOKEN={P} curl -H 'X: {P}' h", f"echo a b | x -p {P}", f"x -p{P} --pw={P}"):
        once = hide_secrets(command)
        assert hide_secrets(once) == once


def test_secret_names():
    assert all(map(secret_name, ("API_KEY", "pw", "DB_PASS", "gh-token", "accessKey", "x.sig")))
    assert not any(map(secret_name, ("author", "output", "keyboard", "project", "design", "path")))


@pytest.mark.parametrize("piece", [
    "'", '"', "\\", "$(", '"$(', "`", "<<<", "a=", "-p ", "--password ", "x:y@", "(", "key=",
    "'a b' ", '"\\"a b\\"" ', "/p:", "=", "$'", "-", " ", "key", "…",
])
@pytest.mark.parametrize("start", ["", "x ", "x -", "curl -H "])
def test_linear(start, piece):
    def cost(n):
        text = start + piece * (n // len(piece))
        best = float("inf")
        for _ in range(3):
            began = time.perf_counter()
            hide_secrets(text)
            best = min(best, time.perf_counter() - began)
        return best

    small, big = cost(10_000), cost(80_000)
    assert big < 0.1 or big < 8 * small * 3, (start, piece, small, big)

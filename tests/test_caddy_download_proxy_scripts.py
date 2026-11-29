from pathlib import Path
from hashlib import sha256
import os
import shutil
import subprocess
import tempfile
import unittest

from xray_vps_manager.caddy.service import PACKAGE_INSTALLER
from xray_vps_manager.commands.manager_update import safe_extract_archive


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install-caddy-download-proxy.sh"
STANDALONE_INSTALLER = Path(PACKAGE_INSTALLER)
CADDY_MENU = ROOT / "caddy-menu"


class CaddyDownloadProxyScriptTests(unittest.TestCase):
    def test_installer_shell_syntax(self) -> None:
        for installer in (INSTALLER, STANDALONE_INSTALLER):
            with self.subTest(installer=installer):
                result = subprocess.run(["bash", "-n", str(installer)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_menu_wrapper_shell_syntax(self) -> None:
        result = subprocess.run(
            ["bash", "-n", str(CADDY_MENU)],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        self.assertEqual(result.returncode, 0, result.stderr)

    def test_installer_installs_caddy_menu_without_xray_runtime(self) -> None:
        content = STANDALONE_INSTALLER.read_text(encoding="utf-8")

        self.assertIn('INSTALLED_MENU_PATH="${INSTALLED_MENU_PATH:-/usr/local/sbin/caddy-menu}"', content)
        self.assertIn('install -m 0755 "$SELF_PATH" "$INSTALLED_MENU_PATH"', content)
        self.assertNotIn("/usr/local/bin/xray", content)
        self.assertNotIn("manager.db", content)
        self.assertNotIn("xray.service", content)
        self.assertNotIn("xray-telegram", content)

    def test_installer_copies_as_a_standalone_file(self) -> None:
        self.assertFalse(INSTALLER.is_symlink())
        self.assertFalse(STANDALONE_INSTALLER.is_symlink())
        self.assertEqual(
            INSTALLER.read_bytes(), STANDALONE_INSTALLER.read_bytes(),
            "Обнови копию командой cp install-caddy-download-proxy.sh xray_vps_manager/caddy/",
        )
        self.assert_autonomous_pair(ROOT)

    def assert_autonomous_pair(self, source: Path) -> None:
        with tempfile.TemporaryDirectory() as directory:
            copied = Path(directory)
            for name in (INSTALLER.name, CADDY_MENU.name):
                script = Path(shutil.copy2(source / name, copied))
                result = subprocess.run(
                    ["bash", str(script), "--help"], capture_output=True, text=True, cwd=copied, check=True,
                )
                self.assertIn("Usage:", result.stdout)

    @unittest.skipUnless(shutil.which("git"), "Для проверки экспорта релиза нужен Git")
    def test_release_archive_contains_the_autonomous_pair_and_packaged_installer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checkout = root / "checkout"
            entries = [INSTALLER, STANDALONE_INSTALLER, CADDY_MENU]
            attributes = ROOT / ".gitattributes"
            if attributes.exists():
                entries.append(attributes)
            for entry in entries:
                destination = checkout / entry.relative_to(ROOT)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(entry, destination, follow_symlinks=False)

            git = ["git", "-C", str(checkout)]
            subprocess.run([*git, "init", "--quiet"], check=True)
            subprocess.run([*git, "add", "."], check=True)
            tree = subprocess.check_output([*git, "write-tree"], text=True).strip()
            archive = root / "release.tar.gz"
            subprocess.run(
                [*git, "archive", "--format=tar.gz", "--prefix=release/", "-o", str(archive), tree], check=True,
            )
            release = safe_extract_archive(archive, root / "unpacked")
            self.assert_autonomous_pair(release)
            packaged = release / STANDALONE_INSTALLER.relative_to(ROOT)
            self.assertEqual((release / INSTALLER.name).read_bytes(), packaged.read_bytes())
            result = subprocess.run(["bash", str(packaged), "package-version"], capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip(), "2.11.9")

    def test_install_and_stage_use_the_same_signed_version_and_installation_pins_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            installer = root / INSTALLER.name
            content = STANDALONE_INSTALLER.read_text()
            # Меняем только корни системных файлов, сетевые команды подменены ниже.
            for system_dir in ("/etc/apt", "/etc/ssl/certs", "/usr/share/keyrings", "/var/lib/xray-caddy"):
                content = content.replace(system_dir, directory + system_dir)
            content = content.replace("CADDY_PACKAGE_BINARY=/usr/bin/caddy", f"CADDY_PACKAGE_BINARY={root}/usr/bin/caddy")
            installer.write_text(content)
            for relative in ("etc/apt/sources.list.d", "etc/apt/preferences.d", "etc/ssl/certs",
                             "usr/share/keyrings", "usr/bin", "var/lib/dpkg", "bin", "stage"):
                (root / relative).mkdir(parents=True)
            for name in ("bash", "grep", "mktemp", "dirname", "basename", "cat", "cmp", "chmod", "ln", "mkdir", "mv",
                         "rm", "sha256sum", "head"):
                executable = shutil.which(name)
                self.assertIsNotNone(executable, name)
                (root / "bin" / name).symlink_to(executable)

            def fake(name, body):
                script = root / "bin" / name
                script.write_text("#!/bin/bash\nset -eu\n" + body)
                script.chmod(0o755)

            fake("id", """if [[ "${2:-}" == _apt ]]; then echo 42; else echo 0; fi\n""")
            fake("apt-config", """if [[ "$2" == sandbox_user ]]; then
  echo "sandbox_user='_apt'"
elif [[ "$2" == status_file && "$3" == Dir::State::status/f ]]; then
  printf "status_file='%s/status'\\n" "$DPKG_DIR"
else
  printf "source_file='%s/sources.list'\\nsource_dir='%s/sources.list.d/'\\n" "$APT_ROOT" "$APT_ROOT"
fi
""")
            fake("dpkg", 'test "$1" = --print-architecture\necho amd64\n')
            fake("install", """if [[ "$*" == "-d -m 0700 -- $CADDY_APT_STATE_DIR" ]]; then
  mkdir -p -m 0700 "$CADDY_APT_STATE_DIR"
  exit
fi
test "$*" = "-d -m 0700 -o _apt ${@: -1}"
mkdir -m 0700 "${@: -1}"
""")
            fake("flock", 'test "$*" = "-x 9"\ntest -f "$CADDY_APT_STATE_DIR/install.lock"\n')
            fake("perl", """test "$1" = '-MFcntl=F_SETLKW,F_WRLCK,F_SETFD,SEEK_SET,O_RDWR,O_CREAT,O_NOFOLLOW'
test "$2" = '-e'
test "$4" = "$DPKG_DIR"
test "$5 $7" = 'bash package-recover-locked'
if [[ "${CADDY_PURGE_BEFORE_SYSTEM_LOCK:-}" == true ]]; then
  rm "$CADDY_DPKG_STATE"
fi
if [[ "${CADDY_SYSTEM_LOCK_FAILURE:-}" == true ]]; then
  exit 1
fi
shift 4
exec "$@"
""")
            fake("stat", """test "$1 $2 $3 $4" = "-c %d:%i:%y:%z -- $CADDY_INSTALLED_BINARY"
printf '%s\\n' "${CADDY_PACKAGE_IDENTITY:-first-install}"
""")
            fake("runuser", """test "$1 $2 $3" = '-u _apt --'
shift 3
exec "$@"
""")
            fake("dd", """test "$2" = iflag=nofollow,nonblock,count_bytes
test "$3" = "count=$((${#CADDY_APT_BYTES} + 1))"
test ! -L "${1#if=}"
cat "${1#if=}"
""")
            fake("curl", """printf 'curl %s\\n' "$*" >> "$CALLS"
test -s "$CADDY_CA_BUNDLE" || exit 60
printf '%s' "${CADDY_SIGNING_KEY:-key}" > "${@: -1}"
if [[ "${CADDY_CURL_FAIL:-}" == true ]]; then
  exit 22
fi
""")
            fake("update-ca-certificates", """printf 'update-ca-certificates\\n' >> "$CALLS"
printf 'fixture CA certificate bundle' > "$CADDY_CA_BUNDLE"
""")
            fake("gpg", "cat\n")
            fake("apt-get", """printf 'apt-get %s\\n' "$*" >> "$CALLS"
case " $* " in
  *" indextargets "*)
    fixture="${CADDY_SOURCE_FIXTURE:-}"
    if [[ -z "$fixture" && -f "$APT_ROOT/sources.list.d/caddy-stable.list" ]]; then
      fixture="$APT_ROOT/sources.list.d/caddy-stable.list"
    fi
    for option in "$@"; do
      if [[ "$option" == Dir::Etc::sourceparts=* ]]; then
        overlay="${option#Dir::Etc::sourceparts=}"
        grep -qF 'https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main' "$overlay"/xray-caddy.*.list
        if [[ -n "$fixture" ]]; then
          test "$overlay/${fixture##*/}" -ef "$fixture"
        fi
        if [[ "${CADDY_SOURCE_CONFLICT:-}" == true ]]; then
          echo 'E: Conflicting values set for option Signed-By' >&2
          exit 100
        fi
        exit 0
      fi
    done
    if [[ -n "$fixture" ]]; then
      printf '%s:1|Packages|main|amd64\\n' "$fixture"
    fi
    ;;
  *" update "*)
    for option in "$@"; do
      if [[ "$option" == Dir::Etc::sourcelist=* ]]; then
        IFS= read -r entry < "${option#Dir::Etc::sourcelist=}"
        key="${entry#*signed-by=}"
        key="${key%%]*}"
        test "$key" != "$CADDY_SYSTEM_KEYRING"
        test "$(cat "$key")" = "${CADDY_SIGNING_KEY:-key}"
        if [[ "${CADDY_KEY_SIGNATURE_REJECT:-}" == true ]]; then
          echo 'E: invalid repository signature' >&2
          exit 100
        fi
      fi
    done
    ;;
  *" download caddy="*)
    specification="${@: -1}"
    filename="caddy_${specification#caddy=}_amd64.deb"
    if [[ " $* " == *" --print-uris "* ]]; then
      [[ " $* " == *" Acquire::ForceHash=SHA256 "* ]]
      printf "'https://dl.cloudsmith.io/example.deb' %s %s SHA256:%s\\n" \
        "$filename" "${#CADDY_APT_BYTES}" "$CADDY_APT_HASH"
      exit 0
    fi
    [[ " $* " == *" APT::Sandbox::User=_apt "* ]]
    [[ "$PWD" == */download ]]
    printf '%s' "${CADDY_REPLACE_APT_BYTES:-$CADDY_APT_BYTES}" > "$filename"
    if [[ "${CADDY_RACE:-}" == download ]]; then
      printf 'installed' > "$CADDY_DPKG_STATE"
    fi
    ;;
  *" install -y ca-certificates curl gpg "*)
    printf installed > "$CADDY_CA_PACKAGE"
    if [[ "${CADDY_CA_INSTALL_NO_BUNDLE:-}" != true ]]; then
      printf 'fixture CA certificate bundle' > "$CADDY_CA_BUNDLE"
    fi
    ;;
  *" install "*)
    [[ " $* " == *" --no-upgrade "* ]]
    if [[ "${CADDY_RACE:-}" == skipped ]]; then
      printf 'installed' > "$CADDY_DPKG_STATE"
      exit 0
    fi
    if [[ "${CADDY_RACE:-}" == pre-invoke ]]; then
      printf 'unpacked' > "$CADDY_DPKG_STATE"
    fi
    pre_hook=""
    record_hook=""
    post_hook=""
    for option in "$@"; do
      case "$option" in
        DPkg::Pre-Invoke::=*) pre_hook="${option#DPkg::Pre-Invoke::=}" ;;
        DPkg::Options::=--pre-invoke=*) record_hook="${option#DPkg::Options::=--pre-invoke=}" ;;
        DPkg::Post-Invoke::=*) post_hook="${option#DPkg::Post-Invoke::=}" ;;
      esac
    done
    [[ -n "$pre_hook" && -n "$record_hook" && -n "$post_hook" ]]
    /bin/sh -c "$pre_hook" || exit 100
    test "$(cat "$CADDY_APT_STATE_DIR/pending")" = "expected $CADDY_APT_HASH"
    if [[ "${CADDY_APT_FAILURE:-}" == before-install ]]; then
      /bin/sh -c "$post_hook" || exit 100
      exit 100
    fi
    printf 'unpacked' > "$CADDY_DPKG_STATE"
    printf '%s' "${CADDY_UNPACKED_BYTES:-$CADDY_APT_BYTES}" > "$CADDY_INSTALLED_BINARY"
    DPKG_HOOK_ACTION=configure /bin/sh -c "$record_hook" || exit 100
    printf 'installed' > "$CADDY_DPKG_STATE"
    if [[ "${CADDY_APT_FAILURE:-}" == skip-apt-post-hook || "${CADDY_APT_FAILURE:-}" == dpkg-post-hook ]]; then
      exit 100
    fi
    /bin/sh -c "$post_hook" || exit 100
    test -s "$APT_PIN"
    rm "$CADDY_DPKG_STATE"
    if [[ "${CADDY_APT_FAILURE:-}" == after-install ]]; then
      exit 100
    fi
    exit 0
    ;;
esac
""")
            fake("dpkg-deb", """if [[ "$1" == --extract ]]; then
  mkdir -p "$3/usr/bin"
  printf '%s' "$CADDY_APT_BYTES" > "$3/usr/bin/caddy"
  exit
fi
case "${@: -1}" in
  Package) printf 'caddy\\n' ;;
  Version) printf '%s\\n' "${DEB_VERSION:-2.11.9}" ;;
esac
""")
            fake("dpkg-query", """if [[ "${@: -1}" == ca-certificates ]]; then
  cat "$CADDY_CA_PACKAGE" 2>/dev/null
  exit
fi
state="$(cat "$CADDY_DPKG_STATE" 2>/dev/null)"
if [[ "$*" == *'${Version}'* ]]; then
  printf '%s %s' "$state" "${CADDY_DPKG_VERSION:-2.11.9}"
else
  printf '%s' "$state"
fi
""")
            calls = root / "calls"
            pin = root / "etc/apt/preferences.d/xray-caddy.pref"
            source = root / "etc/apt/sources.list.d/caddy-stable.list"
            package_state = root / "dpkg-state"
            pending = root / "var/lib/xray-caddy/pending"
            keyring = root / "usr/share/keyrings/caddy-stable-archive-keyring.gpg"
            ca_bundle = root / "etc/ssl/certs/ca-certificates.crt"
            ca_package = root / "ca-package"
            ca_bundle.write_text("fixture CA certificate bundle")
            ca_package.write_text("installed")
            archive_bytes = "fixture-data"
            env = {**os.environ, "PATH": str(root / "bin"), "CALLS": str(calls), "APT_PIN": str(pin),
                   "CADDY_DPKG_STATE": str(package_state), "APT_ROOT": str(root / "etc/apt"),
                   "CADDY_APT_STATE_DIR": str(pending.parent),
                   "DPKG_DIR": str(root / "var/lib/dpkg"),
                   "CADDY_INSTALLED_BINARY": str(root / "usr/bin/caddy"),
                   "CADDY_SYSTEM_KEYRING": str(keyring), "CADDY_APT_BYTES": archive_bytes,
                   "CADDY_APT_HASH": sha256(archive_bytes.encode()).hexdigest(),
                   "CADDY_CA_BUNDLE": str(ca_bundle), "CADDY_CA_PACKAGE": str(ca_package)}

            def run(*args, entrypoint=installer, **overrides):
                return subprocess.run(
                    ["bash", str(entrypoint), *map(str, args)],
                    capture_output=True, text=True, env={**env, **overrides},
                )

            staged = run("package-download", root / "stage")
            self.assertEqual(staged.returncode, 0, staged.stderr)
            archive, = (root / "stage").glob("*.deb")
            self.assertEqual(archive.read_text(), archive_bytes)
            self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
            self.assertFalse(pin.exists())
            self.assertFalse(source.exists())
            original_keyring = keyring.stat().st_ino
            rejected = run("package-install-staged", archive, DEB_VERSION="2.11.8")
            self.assertNotEqual(rejected.returncode, 0)
            self.assertFalse(pin.exists())
            installed = run("package-install-staged", archive)
            self.assertEqual(installed.returncode, 0, installed.stderr)
            self.assertFalse(pending.exists())
            self.assertTrue(any(line.endswith(f" {archive}") and "install -y --no-upgrade" in line
                                for line in calls.read_text().splitlines()))
            original_source = source.stat().st_ino
            menu = root / "caddy-menu"
            shutil.copy2(installer, menu)
            again = run("install-caddy", entrypoint=menu)
            self.assertEqual(again.returncode, 0, again.stderr)
            trace = calls.read_text()
            self.assertEqual(trace.count("gpg.key"), 2)
            restricted = "/caddy-stable.list -o Dir::Etc::sourceparts=- -o APT::Default-Release="
            self.assertEqual(trace.count(f"{restricted} --no-list-cleanup -o APT::Update::Error-Mode=any update"), 2)
            self.assertEqual(trace.count(f"{restricted} -o Acquire::ForceHash=SHA256 --print-uris download caddy=2.11.9"), 2)
            self.assertEqual(trace.count(f"{restricted} -o APT::Sandbox::User=_apt download caddy=2.11.9"), 2)
            self.assertEqual(source.stat().st_ino, original_source)
            self.assertEqual(source.read_text(),
                             f"deb [signed-by={keyring}] "
                             "https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main\n")
            self.assertEqual(keyring.read_text(), "key")
            self.assertEqual(keyring.stat().st_ino, original_keyring)
            self.assertEqual(pin.read_text(),
                             "Package: caddy\nPin: version 2.11.9\nPin-Priority: 990\n\n"
                             "Package: caddy\nPin: version *\nPin-Priority: -1\n")

            previous_pin = b"Package: caddy\nPin: version 2.6.2*\nPin-Priority: 700\n"
            source.unlink()
            pin.unlink()
            for prior in (None, previous_pin):
                with self.subTest(apt_failure="before-install", previous_pin=prior is not None):
                    if prior is not None:
                        pin.write_bytes(prior)
                    result = run("package-install-staged", archive, CADDY_APT_FAILURE="before-install")
                    self.assertEqual(result.returncode, 100, result.stderr)
                    self.assertEqual(pin.read_bytes() if pin.exists() else None, prior)
                    self.assertFalse(source.exists())
                    self.assertFalse(pending.exists())
            result = run("package-install-staged", archive, CADDY_APT_FAILURE="after-install")
            self.assertEqual(result.returncode, 100, result.stderr)
            self.assertIn("Pin: version 2.11.9", pin.read_text())
            self.assertTrue(source.exists())
            source.unlink()
            pin.unlink()

            mktemp = root / "bin/mktemp"
            real_mktemp = mktemp.resolve()
            mktemp.unlink()
            fake("mktemp", f"""if [[ "${{1:-}}" == "$CADDY_APT_STATE_DIR"/.caddy-apt.* ]]; then
  if [[ "${{CADDY_FAIL_PENDING:-}}" == first ||
        ( "${{CADDY_FAIL_PENDING:-}}" == second && -f "$CADDY_DPKG_STATE" ) ]]; then
    exit 1
  fi
fi
exec "{real_mktemp}" "$@"
""")
            result = run("package-install-staged", archive, CADDY_FAIL_PENDING="first")
            self.assertEqual(result.returncode, 100, result.stderr)
            self.assertFalse(package_state.exists())
            self.assertFalse(pending.exists())
            self.assertFalse(pin.exists())
            self.assertFalse(source.exists())

            expected_record = f"expected {env['CADDY_APT_HASH']}\n"
            result = run("package-install-staged", archive, CADDY_UNPACKED_BYTES="another binary")
            self.assertEqual(result.returncode, 100, result.stderr)
            self.assertEqual(package_state.read_text(), "unpacked")
            self.assertIn("does not match the staged package", result.stderr)
            self.assertEqual(pending.read_text(), expected_record)
            fake("caddy", "echo v2.11.9\n")
            for state in ("unpacked", "installed"):
                with self.subTest(mismatched_binary=state):
                    package_state.write_text(state)
                    rejected = run("package-install")
                    self.assertEqual(rejected.returncode, 1, rejected.stderr)
                    self.assertIn(f"Caddy package state: {state} 2.11.9", rejected.stderr)
                    self.assertIn("does not match the recorded SHA-256", rejected.stderr)
                    self.assertNotIn("already installed", rejected.stdout)
                    self.assertEqual(pending.read_text(), expected_record)
                    self.assertFalse(pin.exists())
                    self.assertFalse(source.exists())
            package_state.unlink()
            pending.unlink()
            (root / "bin/caddy").unlink()

            result = run("package-install-staged", archive, CADDY_FAIL_PENDING="second")
            self.assertEqual(result.returncode, 100, result.stderr)
            self.assertEqual(package_state.read_text(), "unpacked")
            self.assertEqual(pending.read_text(), expected_record)
            self.assertFalse(pin.exists())
            self.assertFalse(source.exists())
            fake("caddy", "echo v2.11.9\n")
            trace_before_recovery = calls.read_text().splitlines()

            package_state.write_text("installed")
            rejected = run("package-install")
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("Caddy package state: installed 2.11.9", rejected.stderr)
            self.assertNotIn("already installed", rejected.stdout)
            self.assertEqual(pending.read_text(), expected_record)
            self.assertFalse(pin.exists())
            self.assertFalse(source.exists())

            package_state.write_text("unpacked")
            rejected = run("package-install")
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("Caddy package state: unpacked 2.11.9", rejected.stderr)
            self.assertIn("dpkg --configure caddy", rejected.stderr)
            self.assertNotIn("already installed", rejected.stdout)
            self.assertEqual(pending.read_text().strip(), "unpacked first-install")
            self.assertFalse(pin.exists())
            self.assertFalse(source.exists())

            package_state.write_text("installed")
            recovered = run("package-install")
            self.assertEqual(recovered.returncode, 0, recovered.stderr)
            self.assertIn("Pin: version 2.11.9", pin.read_text())
            self.assertTrue(source.exists())
            self.assertFalse(pending.exists())
            self.assertFalse(any(" install " in call or " download " in call
                                 for call in calls.read_text().splitlines()[len(trace_before_recovery):]))
            pin.unlink()
            source.unlink()
            package_state.unlink()
            (root / "bin/caddy").unlink()

            for failure in ("pin-unavailable", "skip-apt-post-hook", "dpkg-post-hook"):
                with self.subTest(recovery=failure):
                    unavailable = pin.parent.with_name("preferences-unavailable")
                    if failure == "pin-unavailable":
                        pin.parent.rename(unavailable)
                    result = run("package-install-staged", archive, CADDY_APT_FAILURE=failure)
                    self.assertEqual(result.returncode, 100, result.stderr)
                    self.assertEqual(package_state.read_text(), "installed")
                    self.assertEqual(pending.read_text().strip(), "unpacked first-install")
                    self.assertFalse(pin.exists())
                    self.assertFalse(source.exists())
                    if failure == "pin-unavailable":
                        unavailable.rename(pin.parent)
                    fake("caddy", "echo v2.11.9\n")
                    trace_before_retry = calls.read_text().splitlines()
                    blocked = run("package-recover", CADDY_SYSTEM_LOCK_FAILURE="true")
                    self.assertNotEqual(blocked.returncode, 0)
                    self.assertFalse(pin.exists())
                    self.assertFalse(source.exists())
                    self.assertTrue(pending.exists())

                    purged = run("package-recover", CADDY_PURGE_BEFORE_SYSTEM_LOCK="true")
                    self.assertEqual(purged.returncode, 0, purged.stderr)
                    self.assertFalse(pin.exists())
                    self.assertFalse(source.exists())
                    self.assertTrue(pending.exists())
                    package_state.write_text("installed")

                    for overrides in ({"CADDY_PACKAGE_IDENTITY": "from-another-install"},
                                      {"CADDY_DPKG_VERSION": "2.11.8"}):
                        ignored = run("package-recover", **overrides)
                        self.assertEqual(ignored.returncode, 0, ignored.stderr)
                        self.assertFalse(pin.exists())
                        self.assertFalse(source.exists())
                        self.assertTrue(pending.exists())
                    recovered = run("package-install")
                    self.assertEqual(recovered.returncode, 0, recovered.stderr)
                    self.assertIn("Pin: version 2.11.9", pin.read_text())
                    self.assertTrue(source.exists())
                    self.assertFalse(pending.exists())
                    self.assertFalse(any(" install " in call or " download " in call
                                         for call in calls.read_text().splitlines()[len(trace_before_retry):]))
                    pin.unlink()
                    source.unlink()
                    package_state.unlink()
                    (root / "bin/caddy").unlink()

            for race in ("download", "skipped", "pre-invoke"):
                with self.subTest(race=race):
                    if race != "download":
                        pin.write_bytes(previous_pin)
                    result = run("package-install", CADDY_RACE=race)
                    self.assertEqual(result.returncode, 75, result.stderr)
                    self.assertIn("Caddy appeared during installation", result.stderr)
                    self.assertEqual(pin.read_bytes() if pin.exists() else None,
                                     None if race == "download" else previous_pin)
                    self.assertFalse(source.exists())
                    self.assertIn(package_state.read_text(), ("installed", "unpacked"))
                    package_state.unlink()

            compatible_sources = {
                "already-configured.list": (
                    f"deb [signed-by={keyring}] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main\n"
                ),
                "already-configured.sources": (
                    "Types: deb\nURIs: https://dl.cloudsmith.io/public/caddy/stable/deb/debian\n"
                    f"Suites: any-version\nComponents: main\nSigned-By: {keyring}\n"
                ),
            }
            for name, contents in compatible_sources.items():
                with self.subTest(source=name):
                    existing = source.with_name(name)
                    existing.write_text(contents.replace(str(keyring), "/etc/apt/keyrings/other.gpg"))
                    pin.write_bytes(previous_pin)
                    calls.unlink()
                    rejected = run("package-install", CADDY_SOURCE_FIXTURE=str(existing), CADDY_SOURCE_CONFLICT="true")
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertIn(str(existing), rejected.stderr)
                    self.assertEqual(pin.read_bytes(), previous_pin)
                    self.assertFalse(source.exists())
                    self.assertNotIn(" download ", calls.read_text())

                    # Даже с заранее скачанным архивом проверка внутри установки защищает pin и источники.
                    rejected = run("package-install-staged", archive, CADDY_SOURCE_FIXTURE=str(existing),
                                   CADDY_SOURCE_CONFLICT="true")
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertIn(str(existing), rejected.stderr)
                    self.assertEqual(pin.read_bytes(), previous_pin)
                    self.assertFalse(source.exists())

                    existing.write_text(contents)
                    reused = run("package-install", CADDY_SOURCE_FIXTURE=str(existing))
                    self.assertEqual(reused.returncode, 0, reused.stderr)
                    self.assertEqual(existing.read_text(), contents)
                    self.assertFalse(source.exists())
                    self.assertIn("Pin: version 2.11.9", pin.read_text())
                    existing.unlink()

            rotate = root / "rotate"
            rotate.mkdir()
            for failure in ("CADDY_CURL_FAIL", "CADDY_KEY_SIGNATURE_REJECT"):
                with self.subTest(key_refresh_failure=failure):
                    failed = run("package-download", rotate, CADDY_SIGNING_KEY="rotated-key", **{failure: "true"})
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertEqual(keyring.read_text(), "key")
                    self.assertEqual(keyring.stat().st_ino, original_keyring)
                    self.assertEqual(list(rotate.iterdir()), [])
            rotated = run("package-download", rotate, CADDY_SIGNING_KEY="rotated-key")
            self.assertEqual(rotated.returncode, 0, rotated.stderr)
            self.assertEqual(keyring.read_text(), "rotated-key")
            self.assertNotEqual(keyring.stat().st_ino, original_keyring)

            tampered = root / "tampered"
            tampered.mkdir()
            rejected = run("package-download", tampered, CADDY_REPLACE_APT_BYTES="mutated-data")
            self.assertEqual(rejected.returncode, 1, rejected.stderr)
            self.assertIn("does not match the signed APT index", rejected.stderr)
            self.assertEqual(list(tampered.iterdir()), [])
            self.assertEqual(keyring.read_text(), "rotated-key")

            bootstrap = root / "bootstrap-ca"
            bootstrap.mkdir()
            ca_package.unlink()
            ca_bundle.unlink()
            calls.unlink()
            bootstrap_result = run("package-download", bootstrap)
            self.assertEqual(bootstrap_result.returncode, 0, bootstrap_result.stderr)
            self.assertEqual(ca_package.read_text(), "installed")
            bootstrap_calls = calls.read_text().splitlines()
            install_step = next(index for index, line in enumerate(bootstrap_calls)
                                if " install -y ca-certificates curl gpg" in line)
            fetch_step = next(index for index, line in enumerate(bootstrap_calls) if line.startswith("curl "))
            self.assertLess(install_step, fetch_step)
            self.assertNotIn("update-ca-certificates", bootstrap_calls)

            ca_bundle.unlink()
            calls.unlink()
            regenerated = run("package-download", bootstrap, CADDY_CA_INSTALL_NO_BUNDLE="true")
            self.assertEqual(regenerated.returncode, 0, regenerated.stderr)
            regenerate_calls = calls.read_text().splitlines()
            fetch_step = next(index for index, line in enumerate(regenerate_calls) if line.startswith("curl "))
            self.assertLess(regenerate_calls.index("update-ca-certificates"), fetch_step)
            self.assertTrue(ca_bundle.is_file())

            fake("caddy", "echo v2.6.2\n")
            calls.unlink()
            existing = run("package-install")
            self.assertEqual(existing.returncode, 0, existing.stderr)
            self.assertIn("Caddy already installed: v2.6.2", existing.stdout)
            self.assertFalse(calls.exists())

    def test_proxy_config_contains_required_caddy_reverse_proxy_options(self) -> None:
        content = STANDALONE_INSTALLER.read_text(encoding="utf-8")

        self.assertIn("reverse_proxy $(upstream_url) {", content)
        self.assertIn("header_up Host ${UPSTREAM_DOMAIN}", content)
        self.assertIn("tls_server_name ${UPSTREAM_DOMAIN}", content)
        self.assertIn("flush_interval -1", content)
        self.assertIn("import ${CADDY_CONF_DIR}/*.caddy", content)
        self.assertNotIn("encode zstd gzip", content)

    def test_configure_flow_is_interactive_and_descriptive(self) -> None:
        content = STANDALONE_INSTALLER.read_text(encoding="utf-8")

        self.assertIn("Что сейчас настраивается", content)
        self.assertIn("Изменить DOWNLOAD_DOMAIN", content)
        self.assertIn("Изменить UPSTREAM_DOMAIN", content)
        self.assertIn("Preview Caddyfile", content)
        self.assertIn("Preview JSON downloadSettings", content)
        self.assertIn("Применить настройки: записать Caddy config, validate и reload", content)
        self.assertIn("Публичный домен второго сервера", content)
        self.assertIn("Основной xHTTP/TLS домен первого сервера", content)
        self.assertIn("TLS_FINGERPRINT [${TLS_FINGERPRINT}] (номер или значение)", content)
        self.assertIn('4) TLS_FINGERPRINT="ios"', content)
        self.assertIn("Для маскировки под iOS-приложение выбирай ios.", content)
        self.assertIn('prompt_with_validation UPSTREAM_PORT "UPSTREAM_PORT" "${UPSTREAM_PORT:-443}" port', content)
        self.assertNotIn("Выбери UPSTREAM_PORT:", content)
        self.assertIn('prompt_with_validation XHTTP_PATH "XHTTP_PATH" "$XHTTP_PATH" path', content)
        self.assertNotIn("Выбери XHTTP_PATH:", content)
        self.assertIn("TLS_ALPN [${TLS_ALPN}] (номер или список)", content)
        self.assertIn("1) h2 (рекомендуется для XHTTP через Caddy)", content)
        self.assertIn("TLS_PROFILE [${TLS_PROFILE}] (номер или значение)", content)
        self.assertIn("4) TLS_PROFILE=\"tls13\"", content)
        self.assertIn("TLS / Randomizer", content)
        self.assertIn("random-tls-run", content)

    def test_print_download_settings_uses_download_domain_and_xhttp_path(self) -> None:
        env = {
            **os.environ,
            "DOWNLOAD_DOMAIN": "cdn.example.com",
            "UPSTREAM_DOMAIN": "api.example.com",
            "XHTTP_PATH": "/api/v1/sync",
            "XHTTP_MODE": "auto",
            "TLS_ALPN": "h2,http/1.1",
        }
        result = subprocess.run(
            [str(INSTALLER), "menu", "print-download-settings"],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"address": "cdn.example.com"', result.stdout)
        self.assertIn('"serverName": "cdn.example.com"', result.stdout)
        self.assertIn('"path": "/api/v1/sync"', result.stdout)
        self.assertIn('"mode": "auto"', result.stdout)
        self.assertIn('"alpn": ["h2", "http/1.1"]', result.stdout)

    def test_preview_caddyfile_prints_interactive_proxy_config(self) -> None:
        env = {
            **os.environ,
            "DOWNLOAD_DOMAIN": "cdn.example.com",
            "UPSTREAM_DOMAIN": "api.example.com",
            "XHTTP_PATH": "/api/v1/sync",
        }
        result = subprocess.run(
            [str(INSTALLER), "menu", "preview-caddyfile"],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Preview Caddy site config", result.stdout)
        self.assertIn("cdn.example.com {", result.stdout)
        self.assertIn("reverse_proxy https://api.example.com", result.stdout)
        self.assertIn("header_up Host api.example.com", result.stdout)
        self.assertIn("tls_server_name api.example.com", result.stdout)

    def test_preview_caddyfile_includes_selected_tls_profile(self) -> None:
        env = {
            **os.environ,
            "DOWNLOAD_DOMAIN": "cdn.example.com",
            "UPSTREAM_DOMAIN": "api.example.com",
            "TLS_PROFILE": "tls13",
        }
        result = subprocess.run(
            [str(INSTALLER), "menu", "preview-caddyfile"],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("protocols tls1.3 tls1.3", result.stdout)

    def test_random_tls_units_match_main_timer_cadence(self) -> None:
        content = STANDALONE_INSTALLER.read_text(encoding="utf-8")

        self.assertIn('RANDOM_TLS_SERVICE_NAME="${RANDOM_TLS_SERVICE_NAME:-xhttp-download-proxy-random-tls.service}"', content)
        self.assertIn("ExecStart=${INSTALLED_MENU_PATH} random-tls-run --quiet", content)
        self.assertIn("OnUnitActiveSec=15min", content)
        self.assertIn("RandomizedDelaySec=45min", content)
        self.assertIn("AccuracySec=1min", content)
        self.assertIn("TLS_PROFILE=\"$next\"", content)
        self.assertIn("tls12)", content)
        self.assertIn("tls13)", content)

    def test_show_describes_what_each_setting_controls(self) -> None:
        env = {
            **os.environ,
            "DOWNLOAD_DOMAIN": "cdn.example.com",
            "UPSTREAM_DOMAIN": "api.example.com",
            "XHTTP_PATH": "/api/v1/sync",
        }
        result = subprocess.run(
            [str(INSTALLER), "menu", "show"],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Что сейчас настраивается", result.stdout)
        self.assertIn("DOWNLOAD_DOMAIN=cdn.example.com", result.stdout)
        self.assertIn("Публичный домен второго сервера", result.stdout)
        self.assertIn("UPSTREAM_DOMAIN=api.example.com", result.stdout)
        self.assertIn("Основной xHTTP/TLS домен первого сервера", result.stdout)


if __name__ == "__main__":
    unittest.main()

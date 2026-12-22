import stat
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from policythread.keystore import KEY_FILE, KeyFileError, load_or_create_key
from policythread.signing import key_id

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="file permissions work differently on Windows"
)


def pem(key, encryption=None):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption or serialization.NoEncryption(),
    )


def test_a_key_is_created_when_there_is_none(tmp_path):
    key = load_or_create_key(tmp_path / "data")
    assert isinstance(key, Ed25519PrivateKey)
    assert (tmp_path / "data" / KEY_FILE).is_file()


def test_the_same_key_comes_back_every_time(tmp_path):
    first = load_or_create_key(tmp_path)
    second = load_or_create_key(tmp_path)
    assert key_id(first.public_key()) == key_id(second.public_key())


def test_the_file_is_an_unencrypted_pkcs8_pem(tmp_path):
    load_or_create_key(tmp_path)
    content = (tmp_path / KEY_FILE).read_bytes()
    assert content.startswith(b"-----BEGIN PRIVATE KEY-----")


def test_loading_never_changes_an_existing_file(tmp_path):
    load_or_create_key(tmp_path)
    before = (tmp_path / KEY_FILE).read_bytes()
    load_or_create_key(tmp_path)
    assert (tmp_path / KEY_FILE).read_bytes() == before


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"garbage",
        b"-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----\n",
    ],
)
def test_a_damaged_file_stops_the_program_and_is_left_alone(tmp_path, content):
    (tmp_path / KEY_FILE).write_bytes(content)
    with pytest.raises(KeyFileError):
        load_or_create_key(tmp_path)
    assert (tmp_path / KEY_FILE).read_bytes() == content


def test_a_key_of_the_wrong_type_is_refused_and_left_alone(tmp_path):
    content = pem(X25519PrivateKey.generate())
    (tmp_path / KEY_FILE).write_bytes(content)
    with pytest.raises(KeyFileError):
        load_or_create_key(tmp_path)
    assert (tmp_path / KEY_FILE).read_bytes() == content


def test_an_encrypted_key_is_refused_and_left_alone(tmp_path):
    locked = serialization.BestAvailableEncryption(b"secret")
    content = pem(Ed25519PrivateKey.generate(), locked)
    (tmp_path / KEY_FILE).write_bytes(content)
    with pytest.raises(KeyFileError):
        load_or_create_key(tmp_path)
    assert (tmp_path / KEY_FILE).read_bytes() == content


@posix_only
def test_a_new_folder_and_file_are_private_to_the_user(tmp_path):
    folder = tmp_path / "data"
    load_or_create_key(folder)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE((folder / KEY_FILE).stat().st_mode) == 0o600

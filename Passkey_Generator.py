import os
import sys
import io
import json
import base64
import hashlib
import secrets
import struct

try:
    import cbor2
except ImportError:
    print("[ERROR] cbor2 not installed. Run: pip install cbor2")
    sys.exit(1)

try:
    from cryptography.hazmat.primitives.asymmetric.ec import (
        generate_private_key, ECDSA, SECP256R1
    )
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat, PrivateFormat, NoEncryption,
        load_pem_private_key,
    )
except ImportError:
    print("[ERROR] cryptography not installed. Run: pip install cryptography")
    sys.exit(1)

try:
    import requests
except ImportError:
    print("[ERROR] requests not installed. Run: pip install requests")
    sys.exit(1)

if hasattr(sys.stdout, "buffer") and sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

BLIBLI_RP_ID = "account.bliblitiket.com"
BLIBLI_ORIGIN = "https://account.bliblitiket.com"
COSE_ALG_ES256 = -7
FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_AT = 0x40
REG_FLAGS  = FLAG_UP | FLAG_UV | FLAG_AT
LOGIN_FLAGS = FLAG_UP | FLAG_UV

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64url_decode(s: str) -> bytes:
    pad = 4 - len(s) % 4
    if pad != 4:
        s += "=" * pad
    return base64.urlsafe_b64decode(s)


def _build_cose_key(pub_key_x: bytes, pub_key_y: bytes) -> bytes:
    return cbor2.dumps({
        1 : 2,
        3 : -7,
        -1: 1,
        -2: pub_key_x,
        -3: pub_key_y,
    })

def build_registration_authenticator_data(
    rp_id        : str,
    credential_id: bytes,
    pub_key_x    : bytes,
    pub_key_y    : bytes,
) -> bytes:

    rp_id_hash  = hashlib.sha256(rp_id.encode()).digest()
    sign_count  = struct.pack(">I", 0)
    aaguid      = b"\x00" * 16
    cred_id_len = struct.pack(">H", len(credential_id))
    cose_key    = _build_cose_key(pub_key_x, pub_key_y)
    attested_cred_data = aaguid + cred_id_len + credential_id + cose_key
    return rp_id_hash + bytes([REG_FLAGS]) + sign_count + attested_cred_data

def build_login_authenticator_data(rp_id: str) -> bytes:
    rp_id_hash = hashlib.sha256(rp_id.encode()).digest()
    sign_count = struct.pack(">I", 0)
    return rp_id_hash + bytes([LOGIN_FLAGS]) + sign_count


def build_attestation_object(auth_data: bytes) -> bytes:
    return cbor2.dumps({
        "fmt"     : "none",
        "attStmt" : {},
        "authData": auth_data,
    })


def build_login_signature(
    private_key,
    auth_data       : bytes,
    client_data_json: bytes,
) -> bytes:
    signed_data = auth_data + hashlib.sha256(client_data_json).digest()
    return private_key.sign(signed_data, ECDSA(SHA256()))

class PasskeyGenerator:
    def __init__(
        self,
        session : requests.Session,
        base_url: str = "https://account.bliblitiket.com/gateway/gks-unm-go-be/api/v1",
        rp_id   : str = BLIBLI_RP_ID,
        origin  : str = BLIBLI_ORIGIN,
        verbose : bool = True,
    ):
        self.session  = session
        self.base_url = base_url.rstrip("/")
        self.rp_id    = rp_id
        self.origin   = origin
        self.verbose  = verbose

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg)

    def _post(self, endpoint: str, payload: dict) -> dict | None:
        try:
            r = self.session.post(
                f"{self.base_url}{endpoint}",
                data=json.dumps(payload, separators=(",", ":")),
                headers={"Content-Type": "text/plain;charset=UTF-8"},
                timeout=20,
            )
            self._log(f"  >> POST {endpoint}  [{r.status_code}]")
            return r.json()
        except Exception as e:
            self._log(f"  [ERROR] POST {endpoint}: {e}")
            return None

    def get_registration_challenge(self, source: str = "REGISTER_SUCCESS") -> dict | None:
        res = self._post("/passkey/generate-param", {
            "source": source,
            "type"  : "REGISTRATION",
        })
        if not res or res.get("code") != "SUCCESS":
            self._log(f"  [FAIL] generate-param: {res}")
            return None

        data    = res.get("data") or {}
        user    = data.get("user") or {}
        self._log(f"  Challenge : {data.get('challenge', '')[:20]}...")
        self._log(f"  User ID   : {user.get('id')}")
        return {
            "challenge": data.get("challenge", ""),
            "user_id"  : user.get("id"),
            "rp_name"  : (data.get("relyingParty") or {}).get("name", self.rp_id),
        }

    def register(self, source: str = "REGISTER_SUCCESS") -> dict | None:
        self._log("\n[PASSKEY] Registering software passkey...")
        challenge_data = self.get_registration_challenge(source)
        if not challenge_data:
            return None
        challenge = challenge_data["challenge"]
        user_id   = challenge_data["user_id"]
        private_key = generate_private_key(SECP256R1())
        public_key  = private_key.public_key()
        pub_numbers = public_key.public_numbers()
        pub_key_x   = pub_numbers.x.to_bytes(32, "big")
        pub_key_y   = pub_numbers.y.to_bytes(32, "big")
        cred_id_bytes = secrets.token_bytes(16)
        cred_id_b64   = _b64url_encode(cred_id_bytes)
        client_data_dict = {
            "type"       : "webauthn.create",
            "challenge"  : challenge,
            "origin"     : self.origin,
            "crossOrigin": False,
        }
        client_data_bytes = json.dumps(client_data_dict, separators=(",", ":")).encode()
        client_data_b64   = _b64url_encode(client_data_bytes)
        auth_data_bytes = build_registration_authenticator_data(
            self.rp_id, cred_id_bytes, pub_key_x, pub_key_y
        )
        attestation_obj = build_attestation_object(auth_data_bytes)
        attestation_b64 = _b64url_encode(attestation_obj)
        pub_key_der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        pub_key_b64 = _b64url_encode(pub_key_der)
        auth_data_b64 = _b64url_encode(auth_data_bytes)
        reg_res = self._post("/passkey/register", {
            "passkeyRegistrationData": {
                "id"   : cred_id_b64,
                "rawId": cred_id_b64,
                "response": {
                    "attestationObject" : attestation_b64,
                    "clientDataJSON"    : client_data_b64,
                    "transports"        : [],
                    "publicKeyAlgorithm": COSE_ALG_ES256,
                    "publicKey"         : pub_key_b64,
                    "authenticatorData" : auth_data_b64,
                },
                "type"                    : "public-key",
                "clientExtensionResults"  : {},
                "authenticatorAttachment" : "platform",
            },
            "source": source,
        })

        if reg_res and reg_res.get("code") == "SUCCESS":
            priv_pem = private_key.private_bytes(
                Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
            ).decode()
            self._log(f"  [OK] Passkey registered! credential_id={cred_id_b64[:16]}...")
            return {
                "credential_id"  : cred_id_b64,
                "private_key_pem": priv_pem,
                "user_id"        : user_id,
                "rp_id"          : self.rp_id,
            }

        self._log(f"  [FAIL] Register failed: {reg_res}")
        return None

    def get_login_challenge(self) -> str | None:
        res = self._post("/passkey/generate-param", {
            "source": "LOGIN",
            "type"  : "LOGIN",
        })
        if not res or res.get("code") != "SUCCESS":
            self._log(f"  [FAIL] generate-param login: {res}")
            return None
        challenge = (res.get("data") or {}).get("challenge", "")
        self._log(f"  Challenge : {challenge[:20]}...")
        return challenge

    def build_login_assertion(
        self,
        challenge      : str,
        credential_id  : str,
        private_key_pem: str | None = None,
        private_key     = None,
        user_id        : int | None = None,
    ) -> dict | None:
        if private_key is None:
            if private_key_pem is None:
                self._log("  [ERROR] Provide private_key or private_key_pem")
                return None
            private_key = load_pem_private_key(private_key_pem.encode(), password=None)
        auth_data_bytes = build_login_authenticator_data(self.rp_id)
        client_data_dict = {
            "type"       : "webauthn.get",
            "challenge"  : challenge,
            "origin"     : self.origin,
            "crossOrigin": False,
        }
        client_data_bytes = json.dumps(client_data_dict, separators=(",", ":")).encode()
        sig_bytes = build_login_signature(private_key, auth_data_bytes, client_data_bytes)
        user_handle_b64 = (
            base64.b64encode(str(user_id).encode()).decode().rstrip("=")
            if user_id else None
        )

        return {
            "id"   : credential_id,
            "rawId": credential_id,
            "response": {
                "authenticatorData": _b64url_encode(auth_data_bytes),
                "clientDataJSON"   : _b64url_encode(client_data_bytes),
                "signature"        : _b64url_encode(sig_bytes),
                "userHandle"       : user_handle_b64,
            },
            "type"                  : "public-key",
            "clientExtensionResults": {},
        }

    def login(
        self,
        credential_id  : str,
        private_key_pem: str | None = None,
        private_key     = None,
        user_id        : int | None = None,
        ref_url        : str = "https://www.tiket.com/myaccount",
    ) -> str | None:
        self._log("\n[PASSKEY] Performing passkey login...")
        challenge = self.get_login_challenge()
        if not challenge:
            return None

        assertion = self.build_login_assertion(
            challenge       = challenge,
            credential_id   = credential_id,
            private_key_pem = private_key_pem,
            private_key     = private_key,
            user_id         = user_id,
        )
        if not assertion:
            return None

        res = self._post("/auth/login", {
            "type"            : "PASSKEY",
            "passkeyLoginData": assertion,
            "ref"             : ref_url,
        })

        if not res:
            return None

        code         = res.get("code", "")
        redirect_url = (res.get("data") or {}).get("redirectUrl")
        self._log(f"  Code: {code}")

        if code == "SUCCESS" and redirect_url:
            self._log("  [OK] Passkey login successful!")
            return redirect_url

        self._log(f"  [FAIL] {res.get('message')} | {res.get('errors')}")
        return None

def save_passkey(
    output_dir     : str,
    name           : str,
    credential_data: dict,
) -> tuple[str, str]:
    os.makedirs(output_dir, exist_ok=True)
    pem_path = os.path.join(output_dir, f"{name}.pem")
    with open(pem_path, "w", encoding="utf-8") as f:
        f.write(credential_data["private_key_pem"])
    meta = {
        "name"         : name,
        "credential_id": credential_data["credential_id"],
        "user_id"      : credential_data["user_id"],
        "rp_id"        : credential_data["rp_id"],
    }
    json_path = os.path.join(output_dir, f"{name}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=4)

    print(f"  [SAVED] PEM {pem_path}")
    print(f"  [SAVED] Meta {json_path}")
    return json_path, pem_path

def load_passkey(output_dir: str, name: str) -> tuple[dict, object] | tuple[None, None]:
    pem_path  = os.path.join(output_dir, f"{name}.pem")
    json_path = os.path.join(output_dir, f"{name}.json")
    if not os.path.exists(pem_path) or not os.path.exists(json_path):
        print(f"  [ERROR] Passkey files not found for '{name}' in {output_dir}")
        return None, None
    with open(json_path, "r", encoding="utf-8") as f:
        meta = json.load(f)
    with open(pem_path, "rb") as f:
        private_key = load_pem_private_key(f.read(), password=None)
    return meta, private_key

if __name__ == "__main__":
    print("=" * 60)
    print("  Passkey Generator for BliBli Ecosystem Account")
    print("  Supports: Tiket.com, Blibli, Dekoruma, RANCH.")
    print("=" * 60)

    print("\n[GEN] Generating EC P-256 key pair...")

    private_key = generate_private_key(SECP256R1())
    public_key  = private_key.public_key()

    priv_pem = private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    ).decode()

    pub_pem = public_key.public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode()

    print("\n[PRIVATE KEY]")
    print(priv_pem.strip())

    print("\n[PUBLIC KEY]")
    print(pub_pem.strip())
    print()

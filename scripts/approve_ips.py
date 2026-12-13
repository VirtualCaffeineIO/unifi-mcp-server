"""Run on the operator's separate trusted machine with Python and cryptography."""
import base64
import getpass
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key = Path.home() / ".unifi-operator.pem"
if sys.argv[1:] == ["init"]:
    private = Ed25519PrivateKey.generate()
    password = getpass.getpass("New private key password: ").encode()
    with key.open("xb") as stream:
        stream.write(private.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                           ser.BestAvailableEncryption(password)))
    key.with_suffix(".pub").write_bytes(private.public_key().public_bytes_raw())
elif len(sys.argv)==2:
    plan=json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig"))
    data=json.dumps(plan,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    print(json.dumps(plan,indent=2,ensure_ascii=True))
    if input("Approve this exact change? Type APPROVE: ")!="APPROVE":
        sys.exit("Declined")
    private=ser.load_pem_private_key(key.read_bytes(),getpass.getpass("Password: ").encode())
    print(base64.b64encode(private.sign(data)).decode())
else:
    sys.exit("Specify init or a preview JSON file")

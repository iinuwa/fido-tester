#!/usr/bin/python3
from collections import OrderedDict
import json
import uuid

import cbor
import util
import webauthn


def main(s):
    att_obj_bytes = util.b64_decode(s)
    att_obj = cbor.load(att_obj_bytes)

    auth_data = webauthn._parse_authenticator_data(att_obj["authData"])
    flag_sort = {
        "UP": 0,
        "RFU1": 1,
        "UV": 2,
        "BE": 3,
        "BS": 4,
        "RFU2": 5,
        "AT": 6,
        "ED": 7,
    }
    att_obj["authData"] = OrderedDict(
        {
            "rp_id_hash": "0x" + auth_data.rp_id_hash.hex(),
            "flags": sorted(auth_data.flags, key=lambda x: flag_sort[x]),
            "sign_count": auth_data.sign_count,
            "attested_credential_data": None,
            "extensions": None,
        }
    )
    if "AT" in auth_data.flags:
        cred_pub_key = cbor.load(auth_data.pub_key_bytes)
        for k in cred_pub_key:
            if isinstance(cred_pub_key[k], memoryview):
                cred_pub_key[k] = "0x" + cred_pub_key[k].hex()
        att_obj["authData"]["attested_credential_data"] = OrderedDict(
            {
                "aaguid": str(uuid.UUID(bytes=auth_data.aaguid.tobytes())),
                "credentialIdLength": len(auth_data.cred_id),
                "credentialId": util.b64_encode(auth_data.cred_id),
                "credentialPublicKey": cred_pub_key,
            }
        )
    if "ED" in auth_data.flags:
        att_obj["authData"]["extensions"] = auth_data.extensions

    print(json.dumps(att_obj, indent=True))


if __name__ == "__main__":
    b64 = input()
    main(b64)

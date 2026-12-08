import subprocess
import json
import magic
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
from plugin_base import StegoPlugin


ZERO_WIDTH_ZERO = "\u200b"
ZERO_WIDTH_ONE = "\u200c"


class DocumentPlugin(StegoPlugin):

    def supported_formats(self) -> list[str]:
        return ["txt"]

    def can_handle(self, filepath: str) -> bool:
        extension = filepath.split(".")[-1].lower()
        return extension in self.supported_formats()

    def get_metadata(self, filepath: str) -> dict:
        result = subprocess.run(
            ["exiftool", "-json", filepath],
            capture_output=True,
            text=True
        )
        data = json.loads(result.stdout)
        return data[0]

    def check_zero_width_chars(self, filepath: str) -> dict:
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()

        zero_count = content.count(ZERO_WIDTH_ZERO)
        one_count = content.count(ZERO_WIDTH_ONE)
        total_hidden_chars = zero_count + one_count

        return {
            "zero_width_zero_count": zero_count,
            "zero_width_one_count": one_count,
            "total_hidden_chars": total_hidden_chars,
            "likely_contains_hidden_data": total_hidden_chars > 0,
        }

    def analyze(self, filepath: str) -> dict:
        detected_type = magic.from_file(filepath)
        mime_type = magic.from_file(filepath, mime=True)
        claimed_extension = filepath.split(".")[-1].lower()

        expected_mime_map = {
            "txt": "text/plain",
        }
        expected_mime = expected_mime_map.get(claimed_extension)
        extension_matches = (mime_type == expected_mime) if expected_mime else (claimed_extension in mime_type)

        metadata = self.get_metadata(filepath)
        zero_width_check = self.check_zero_width_chars(filepath)

        return {
        "filepath": filepath,
        "claimed_extension": claimed_extension,
        "detected_type": detected_type,
        "mime_type": mime_type,
        "extension_matches": extension_matches,
        "metadata": metadata,
        "zero_width_analysis": zero_width_check,
        }

    def embed(self, carrier_path: str, payload_path: str, password: str = None) -> str:
        with open(carrier_path, "r", encoding="utf-8") as f:
            carrier_text = f.read()

        with open(payload_path, "r") as f:
            secret_message = f.read()

        message_bytes = secret_message.encode("utf-8")

        if password:
            salt = get_random_bytes(16)
            key = PBKDF2(password, salt, dkLen=32, count=600000, hmac_hash_module=SHA256)
            cipher = AES.new(key, AES.MODE_GCM)
            nonce = cipher.nonce
            ciphertext, tag = cipher.encrypt_and_digest(message_bytes)
            payload_bytes = salt + nonce + tag + ciphertext
        else:
            payload_bytes = message_bytes

        length_bits = format(len(payload_bytes) * 8, "032b")
        payload_bits = "".join(format(byte, "08b") for byte in payload_bytes)
        full_bits = length_bits + payload_bits

        hidden_chars = ""
        for bit in full_bits:
            if bit == "0":
                hidden_chars += ZERO_WIDTH_ZERO
            else:
                hidden_chars += ZERO_WIDTH_ONE

        stego_text = carrier_text + hidden_chars

        output_path = carrier_path.replace(".txt", "_embedded.txt")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(stego_text)

        return output_path

    def extract(self, carrier_path: str, password: str = None) -> str:
        with open(carrier_path, "r", encoding="utf-8") as f:
            stego_text = f.read()

        bits = ""
        for char in stego_text:
            if char == ZERO_WIDTH_ZERO:
                bits += "0"
            elif char == ZERO_WIDTH_ONE:
                bits += "1"

        length_bits = bits[0:32]
        payload_bit_length = int(length_bits, 2)
        payload_bits = bits[32:32 + payload_bit_length]

        byte_chunks = [payload_bits[i:i+8] for i in range(0, len(payload_bits), 8)]
        payload_bytes = bytes(int(chunk, 2) for chunk in byte_chunks)

        if password:
            salt = payload_bytes[0:16]
            nonce = payload_bytes[16:32]
            tag = payload_bytes[32:48]
            ciphertext = payload_bytes[48:]

            key = PBKDF2(password, salt, dkLen=32, count=600000, hmac_hash_module=SHA256)
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            decrypted_bytes = cipher.decrypt_and_verify(ciphertext, tag)
            recovered_message = decrypted_bytes.decode("utf-8")
        else:
            recovered_message = payload_bytes.decode("utf-8")

        output_path = carrier_path.replace(".txt", "_extracted.txt")
        with open(output_path, "w") as f:
            f.write(recovered_message)

        return output_path
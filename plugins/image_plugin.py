import subprocess
import json
import magic
from PIL import Image
from plugin_base import StegoPlugin
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256


class ImagePlugin(StegoPlugin):

    def supported_formats(self) -> list[str]:
        return ["png", "bmp", "jpg", "jpeg"]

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

    def check_appended_data(self, filepath: str) -> dict:
        with open(filepath, "rb") as f:
            data = f.read()

        iend_marker = b"IEND"
        iend_position = data.find(iend_marker)

        if iend_position == -1:
            return {"error": "IEND marker not found — not a valid PNG or corrupted"}

        end_of_iend_chunk = iend_position + len(iend_marker) + 4
        total_file_size = len(data)
        appended_bytes = total_file_size - end_of_iend_chunk

        return {
            "total_file_size": total_file_size,
            "official_end_position": end_of_iend_chunk,
            "appended_bytes_count": appended_bytes,
            "has_appended_data": appended_bytes > 0,
        }

    def analyze(self, filepath: str) -> dict:
        detected_type = magic.from_file(filepath)
        mime_type = magic.from_file(filepath, mime=True)
        claimed_extension = filepath.split(".")[-1].lower()
        extension_matches = claimed_extension in mime_type
        metadata = self.get_metadata(filepath)
        appended_data_check = self.check_appended_data(filepath)

        return {
            "filepath": filepath,
            "claimed_extension": claimed_extension,
            "detected_type": detected_type,
            "mime_type": mime_type,
            "extension_matches": extension_matches,
            "metadata": metadata,
            "appended_data": appended_data_check,
        }

    def embed(self, carrier_path: str, payload_path: str, password: str = None) -> str:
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

        img = Image.open(carrier_path).convert("RGB")
        pixels = img.load()
        width, height = img.size

        bit_index = 0
        for y in range(height):
            for x in range(width):
                if bit_index >= len(full_bits):
                    break
                r, g, b = pixels[x, y]
                bit = int(full_bits[bit_index])
                new_r = (r & ~1) | bit
                pixels[x, y] = (new_r, g, b)
                bit_index += 1
            if bit_index >= len(full_bits):
                break

        output_path = carrier_path.replace(".png", "_embedded.png")
        img.save(output_path)
        return output_path

    def extract(self, carrier_path: str, password: str = None) -> str:
        img = Image.open(carrier_path).convert("RGB")
        pixels = img.load()
        width, height = img.size

        length_bits = ""
        bit_index = 0
        for y in range(height):
            for x in range(width):
                if bit_index >= 32:
                    break
                r, g, b = pixels[x, y]
                length_bits += str(r & 1)
                bit_index += 1
            if bit_index >= 32:
                break

        payload_bit_length = int(length_bits, 2)

        payload_bits = ""
        bit_index = 0
        total_bits_needed = 32 + payload_bit_length
        for y in range(height):
            for x in range(width):
                if bit_index < 32:
                    bit_index += 1
                    continue
                if bit_index >= total_bits_needed:
                    break
                r, g, b = pixels[x, y]
                payload_bits += str(r & 1)
                bit_index += 1
            if bit_index >= total_bits_needed:
                break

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

        output_path = carrier_path.replace(".png", "_extracted.txt")
        with open(output_path, "w") as f:
            f.write(recovered_message)
        return output_path
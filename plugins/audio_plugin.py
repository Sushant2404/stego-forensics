import subprocess
import json
import wave
import magic
from plugin_base import StegoPlugin
import struct
from  Crypto.Cipher import AES
from  Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256

class AudioPlugin(StegoPlugin):

    def supported_formats(self) -> list[str]:
        return["wav"]
    def can_handle(self, filepath:str) -> bool:
        extension=filepath.split(".")[-1].lower()
        return extension in self.supported_formats()
    def get_metadata(self, filepath:str) -> dict:
        result = subprocess.run(
            ["exiftool", "-json" ,filepath], 
            capture_output = True,
            text= True
        )
        data=json.loads(result.stdout)
        return data[0]

    def analyze(self,filepath:str) -> dict:
        detected_type=magic.from_file(filepath)
        mime_type=magic.from_file(filepath, mime=True)
        claimed_extension=filepath.split(".")[-1].lower()
        extension_matches= claimed_extension in mime_type
        metadata= self.get_metadata(filepath)

        wav_file=wave.open(filepath, "r")
        num_channels=wav_file.getnchannels()
        sample_width=wav_file.getsampwidth()
        frame_rate=wav_file.getframerate()
        num_frames=wav_file.getnframes()
        wav_file.close()

        return {
            "filepath": filepath,
            "claimed_extension": claimed_extension,
            "detected_type": detected_type,
            "mime_type": mime_type,
            "extension_matches": extension_matches,
            "metadata": metadata,
            "wave details": {
                "num_channels": num_channels,
                "sample_width_bytes": sample_width,
                "frame_rate": frame_rate,
                "num_frames": num_frames,
            },
        }

    def embed(self, carrier_path:str, payload_path:str, password:str = None) -> str:
        with open(payload_path,"r") as f:
            secret_message=f.read()

        message_bytes=secret_message.encode("utf-8")

        if password:
            salt=get_random_bytes(16)
            key=PBKDF2(password,salt,dkLen=32,count=600000,hmac_hash_module=SHA256)
            cipher=AES.new(key,AES.MODE_GCM)
            nonce=cipher.nonce
            ciphertext,tag=cipher.encrypt_and_digest(message_bytes)
            payload_bytes=salt+nonce+tag+ciphertext
        else:
            payload_bytes=message_bytes

        length_bits=format(len(payload_bytes)*8,"032b")
        payload_bits="".join(format(byte,"08b") for byte in payload_bytes) 
        full_bits=length_bits + payload_bits

        wav_file = wave.open(carrier_path,"r")
        params=wav_file.getparams()
        num_frames=wav_file.getnframes()
        raw_data=wav_file.readframes(num_frames)
        wav_file.close()

        samples=list(struct.unpack("<"+"h"*num_frames,raw_data))

        for i,bit_char in enumerate(full_bits):
            bit=int(bit_char)
            samples[i]=(samples[i] & ~1) | bit

        modified_data=struct.pack("<"+"h"*len(samples),*samples)
        output_path =carrier_path.replace(".wav","_embedded.wav")
        output_wav = wave.open(output_path, "w")
        output_wav.setparams(params)
        output_wav.writeframes(modified_data)
        output_wav.close()

        return output_path

    def extract(self, carrier_path: str, password: str = None) -> str:
        wav_file = wave.open(carrier_path, "r")
        num_frames = wav_file.getnframes()
        raw_data = wav_file.readframes(num_frames)
        wav_file.close()

        samples = struct.unpack("<" + "h" * num_frames, raw_data)

        length_bits = "".join(str(samples[i] & 1) for i in range(32))
        payload_bit_length = int(length_bits, 2)

        total_bits_needed = 32 + payload_bit_length
        payload_bits = "".join(str(samples[i] & 1) for i in range(32, total_bits_needed))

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

        output_path = carrier_path.replace(".wav", "_extracted.txt")
        with open(output_path, "w") as f:
            f.write(recovered_message)
        return output_path
          
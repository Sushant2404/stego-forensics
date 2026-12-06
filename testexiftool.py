import subprocess
import json

result = subprocess.run(
    ["exiftool", "-json", "test.png"],
    capture_output=True,
    text=True
)

data = json.loads(result.stdout)
metadata = data[0]  # exiftool always returns a list, even for one file

print(metadata["FileType"])
print(metadata["ImageWidth"])
print(metadata)
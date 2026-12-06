import magic

file_type = magic.from_file("main.py")
print(file_type)

mime_type = magic.from_file("main.py", mime=True)
print(mime_type)
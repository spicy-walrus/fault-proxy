# Runs once in the new container: trust zesty-fault-proxy's CA, and let this user give it commands.
set -e
curl -fsS -x http://127.0.0.1:8899 -o /tmp/zesty.der http://fault-proxy.test/ca.crt
sudo openssl x509 -inform der -in /tmp/zesty.der -out /usr/local/share/ca-certificates/zesty.crt
sudo update-ca-certificates
mkdir -p ~/.config/fault-proxy
sudo install -o "$(id -u)" -m 600 /zesty/control-secret ~/.config/fault-proxy/control-secret

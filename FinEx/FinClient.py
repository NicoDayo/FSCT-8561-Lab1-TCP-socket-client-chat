import socket, getpass, nmap, ipaddress, stepic
from PIL import Image
from cryptography.fernet import Fernet

Authentication_port = 12345
evidence = "evidence.png"
Recovered_File = "architect_manifesto.txt"
Encrypted_File = "architect_manifesto.enc"

# scanner
def run_scan(target_host, ports="20-14199"):
    nMap = nmap.PortScanner()

    try:
        ipaddress.ip_address(target_host)
    except ValueError:
        return {"error": f"IP address used is invalid: {target_host}"}
    
    try:
        nMap.scan(target_host, ports, timeout=400)
    except nmap.PortScannerError as error:
        return {"error": f"Nmap error: {error}"}
    
    all_hosts = nMap.all_hosts()
    if not all_hosts:
        return {"error": f"ERROR: No host found: {target_host} unreachable or scan has failed"}
    
    results = {
        "target": target_host,
        "scaninfo": nMap.scaninfo(),
        "hosts": []
    }
        # Port scan information all organized under dictionaries
    for host in all_hosts:
        host_data = {
            "host": host,
            "hostname": nMap[host].hostname(),
            "state": nMap[host].state(),
            "protocols": {}
        }

        for ptcl in nMap[host].all_protocols():
            port_list = list(nMap[host][ptcl].keys())
            port_list.sort()
            host_data["protocols"][ptcl] = []

            for port in port_list:
                content = nMap[host][ptcl][port]
                host_data["protocols"][ptcl].append({
                    "port": port,
                    "state": content.get("state", "unknown"),
                    "service": content.get("name", "")
                })

        results["hosts"].append(host_data)
    return results

def print_scan(results):
    print("\n========== SCAN INFO ==========")
    print("info:", results["scaninfo"])

    for host in results["hosts"]:
        print("\n======================")
        print(f"IP Address: {host['host']}")
        print(f"host: {host['hostname']}")
        print(f"status: {host['state']}")

        for proto, entries in host["protocols"].items():
            print(f"Protocol: {proto}")
            print("----------------------")
            for entry in entries:
                service = f" | {entry['service']}" if entry["service"] else ""
                print(f"Port: {entry['port']} : {entry['state']}{service}")


def open_port_check(results, specific_port):
    for host in results["hosts"]:
        for _, entries in host["protocols"].items():
            for entry in entries:
                if entry["port"] == specific_port and entry["state"] == "open":
                    return True
    return False

# stegan message
def extract_msg(image_path):
    print("\n> STEGANOGRAPHY =======")
    image = Image.open(image_path)
    data = stepic.decode(image)

    if isinstance(data, bytes):
        message = data.decode("utf-8", errors="replace")
    else:
        message = str(data)
    return message

def save_text(message, output_file=Recovered_File):
    with open(output_file, "w", encoding="utf-8") as file:
        file.write(message)
    print(f"saved to: {output_file}")

# fernet encryption
def fernet_enc(message, output_file=Encrypted_File):
    key = Fernet.generate_key()
    cipher = Fernet(key)

    encrypted = cipher.encrypt(message.encode())

    with open(output_file, "wb") as file:
        file.write(encrypted)

    print(f"Enc key: {key.decode()}")
    print(f"Encrypted file saved to: {output_file}")

    return key, encrypted

# auth
def authentication(server_host, server_port=Authentication_port):
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    try:
        client.connect((server_host, server_port))
    except OSError as error:
        print(f"ERROR: Could not connect to server {server_host}:{server_port}")
        return None
    
    print("\n> AUTHENTICATION REQUIRED ==========")

# Password login
    username = input("Username: ").strip()
    while True:
        password = getpass.getpass("Password (input hidden): ")
        client.sendall(f"LOGIN|{username}|{password}\n".encode())
        server_response = client.recv(1024).decode(errors="replace")
        if not server_response:
            print("(Server) disconnected.")
            client.close()
            return None
        
        print(f"(Server) > {server_response}")
        if server_response.startswith("Login Successful"):
            break

        if "Disconnecting" in server_response or "Rate Limited" in server_response:
            client.close()
            return None

    # OTP check
    while True:
        otp = input("Enter 6 digit OTP: ").strip()
        client.sendall(f"OTP|{otp}\n".encode())

        otp_response = client.recv(1024).decode(errors="replace")
        if not otp_response:
            print("(Server) disconnected.")
            client.close()
            return None
        
        print(f"(Server) > {otp_response}")

        if otp_response.startswith("OTP verification SUCCESS"):
            print("Authenticated..")
            return client
        
        if "Disconnecting" in otp_response or "Rate Limited" in otp_response:
            client.close()
            return None


def file_transfer(client, key, encrypted_payload):
    send_confirm = input("Send encrypted data to server? (y/n): ").strip().lower()
    if send_confirm != "y":
        print("transfer cancelled.")
        client.close()
        return

    client.sendall(key + b"\n")
    client.sendall(encrypted_payload)

    final_response = client.recv(1024).decode(errors="replace")
    print(f"(Server) > {final_response.strip()}")

    client.close()


def main():
    target_host = input("Enter server IP: ").strip()
    port_range = input("Enter scan port range (default 20-14199): ").strip() or "20-14199"

    print("\n> PORT SCAN =======")
    scan_results = run_scan(target_host, port_range)

    if "error" in scan_results:
        print(f"ERROR: {scan_results['error']}")
        return

    print_scan(scan_results)

    if not open_port_check(scan_results, Authentication_port):
        print(f"\nPort {Authentication_port} unavailable on specified target.")
        return

    print(f"\nPort {Authentication_port} is open. Target reachable.")

    recovered_message = extract_msg(evidence)

    if not recovered_message:
        print("ERROR: Nothing suspicsious found from the given file")
        return

    print("\nRecovered message preview:")
    print(recovered_message[:120])

    save_text(recovered_message, Recovered_File)
    key, encrypted_payload = fernet_enc(recovered_message, Encrypted_File)

    proceed = input("Continue to authentication, please confirm (y/n): ").strip().lower()
    if proceed != "y":
        print("Authentication cancelled.")
        return

    client = authentication(target_host, Authentication_port)
    if client is None:
        return

    file_transfer(client, key, encrypted_payload)

if __name__ == "__main__":
    main()
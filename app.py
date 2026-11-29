import streamlit as st
import os
import json
import base64
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_FILE = "vault_data.json"

# --- CRYPTOGRAPHY FUNCTIONS (ZERO-KNOWLEDGE) ---

def derive_key(password: str, salt: bytes) -> bytes:
    """Derives a 256-bit AES key from the master password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    return kdf.derive(password.encode("utf-8"))

def encrypt_data(plaintext: bytes, password: str) -> dict:
    """Encrypts bytes using AES-256-GCM with a random salt and nonce."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    
    return {
        "salt": base64.b64encode(salt).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
    }

def decrypt_data(encrypted_dict: dict, password: str) -> bytes:
    """Decrypts AES-256-GCM data. Raises InvalidTag if password is wrong or data tampered."""
    salt = base64.b64decode(encrypted_dict["salt"])
    nonce = base64.b64decode(encrypted_dict["nonce"])
    ciphertext = base64.b64decode(encrypted_dict["ciphertext"])
    
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)

# --- STORAGE HELPERS ---

def load_vault() -> list:
    if not os.path.exists(VAULT_FILE):
        return []
    with open(VAULT_FILE, "r") as f:
        return json.load(f)

def save_vault(data: list):
    with open(VAULT_FILE, "w") as f:
        json.dump(data, f, indent=4)

# --- STREAMLIT UI ---

st.set_page_config(page_title="Zero-Knowledge Vault", page_icon="🔐", layout="centered")
st.title("🔐 Zero-Knowledge Password & File Vault")
st.caption("All encryption happens locally using AES-256-GCM & PBKDF2. Your master password is never saved.")

master_password = st.text_input("Enter Master Password", type="password", help="Used to derive your encryption key on the fly.")

if not master_password:
    st.info("👆 Enter a Master Password above to encrypt new items or unlock existing ones.")
    st.stop()

tab1, tab2, tab3 = st.tabs(["🔑 Save Password", "📁 Encrypt File", "🔓 Unlock Vault"])

# TAB 1: SAVE PASSWORD
with tab1:
    st.subheader("Add New Credential")
    service = st.text_input("Service / Website (e.g., GitHub, Gmail)")
    username = st.text_input("Username / Email")
    secret_pw = st.text_input("Password", type="password")
    
    if st.button("Encrypt & Save Credential"):
        if service and username and secret_pw:
            payload = json.dumps({"username": username, "password": secret_pw}).encode("utf-8")
            encrypted_item = encrypt_data(payload, master_password)
            encrypted_item["type"] = "password"
            encrypted_item["label"] = service
            
            vault = load_vault()
            vault.append(encrypted_item)
            save_vault(vault)
            st.success(f"Credential for '{service}' encrypted and stored!")
        else:
            st.warning("Please fill in all fields.")

# TAB 2: ENCRYPT FILE
with tab2:
    st.subheader("Encrypt Sensitive Document")
    uploaded_file = st.file_uploader("Choose any file (PDF, TXT, PNG, etc.)")
    
    if st.button("Encrypt & Store File") and uploaded_file is not None:
        file_bytes = uploaded_file.read()
        encrypted_item = encrypt_data(file_bytes, master_password)
        encrypted_item["type"] = "file"
        encrypted_item["label"] = uploaded_file.name
        
        vault = load_vault()
        vault.append(encrypted_item)
        save_vault(vault)
        st.success(f"File '{uploaded_file.name}' encrypted and saved to vault!")

# TAB 3: UNLOCK & VIEW
with tab3:
    st.subheader("Stored Vault Items")
    vault = load_vault()
    
    if not vault:
        st.write("Your vault is currently empty.")
    else:
        for idx, item in enumerate(vault):
            with st.expander(f"{'🔑' if item['type'] == 'password' else '📄'} {item['label']}"):
                if st.button("Decrypt Item", key=f"dec_{idx}"):
                    try:
                        decrypted_bytes = decrypt_data(item, master_password)
                        if item["type"] == "password":
                            creds = json.loads(decrypted_bytes.decode("utf-8"))
                            st.write(f"**Username:** `{creds['username']}`")
                            st.write(f"**Password:** `{creds['password']}`")
                        else:
                            st.success("File decrypted in memory!")
                            st.download_button(
                                label="⬇️ Download Decrypted File",
                                data=decrypted_bytes,
                                file_name=item["label"],
                                key=f"dl_{idx}"
                            )
                    except Exception:
                        st.error("❌ Decryption failed! Wrong Master Password or corrupted data.")
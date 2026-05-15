import hashlib
import os
import json
import random

# Simple global variables representing things a non-coder understands
saved_accounts = {}
wrong_password_counts = {}
current_user_password = ""


def save_data_to_file():
    with open("vault_storage.json", "w") as storage_file:
        json.dump(saved_accounts, storage_file)


def load_data_from_file():
    global saved_accounts
    try:
        with open("vault_storage.json", "r") as storage_file:
            saved_accounts = json.load(storage_file)
    except FileNotFoundError:
        saved_accounts = {}


def encrypt_password(plain_text, secret_key):
    scrambled_letters = []
    if not secret_key:
        return ""
    for position in range(len(plain_text)):
        key_char = secret_key[position % len(secret_key)]
        xor_result = ord(plain_text[position]) ^ ord(key_char)
        scrambled_letters.append(f"{xor_result:02x}")
    return "".join(scrambled_letters)


def decrypt_password(scrambled_text, secret_key):
    try:
        if not secret_key or not scrambled_text:
            return "Decryption Error"
        unscrambled_letters = []

        index = 0
        key_index = 0
        while index < len(scrambled_text):
            two_characters = scrambled_text[index: index + 2]
            key_char = secret_key[key_index % len(secret_key)]

            letter_code = int(two_characters, 16) ^ ord(key_char)
            unscrambled_letters.append(chr(letter_code))

            index += 2
            key_index += 1

        return "".join(unscrambled_letters)
    except Exception:
        return "Decryption Error: Data Corrupted"


def check_if_password_is_strong(user_input, username):
    if len(user_input) < 8:
        print("[-] Error: Password must be at least 8 characters long.")
        return False
    if "@" in user_input:
        print("[-] Error: You cannot use the '@' symbol in your password.")
        return False
    if username.lower() in user_input.lower():
        print("[-] Error: Your password cannot contain your username.")
        return False

    found_letter = False
    found_number = False
    found_symbol = False

    for character in user_input:
        if character.isalpha():
            found_letter = True
        elif character.isdigit():
            found_number = True
        elif not character.isalnum():
            found_symbol = True

    if not (found_letter and found_number and found_symbol):
        print("[-] Error: Password must be a mix of letters, numbers, and symbols.")
        return False
    return True


def register_new_account():
    global current_user_password
    print("\n==============================")
    print("      REGISTRATION MENU       ")
    print("==============================")
    username = input("Choose a username: ").strip()
    if username in saved_accounts:
        print("[-] Error: This username is already taken.")
        return

    while True:
        email = input("Enter your recovery email: ").strip()
        if email.lower().endswith("@gmail.com"):
            break
        print("[-] Error: Email must be a valid @gmail.com address.\n")

    while True:
        master_password = input("Create your master password: ")
        if check_if_password_is_strong(master_password, username):
            break
        print("[-] Weak password. Please try a harder one.\n")

    six_digit_pin = str(random.randint(100000, 999999))

    password_salt = os.urandom(16).hex()
    hashed_password = hashlib.sha256((master_password + password_salt).encode('utf-8')).hexdigest()

    pin_salt = os.urandom(16).hex()
    hashed_pin = hashlib.sha256((six_digit_pin + pin_salt).encode('utf-8')).hexdigest()

    saved_accounts[username] = {
        "email": email,
        "master_salt": password_salt,
        "master_hash": hashed_password,
        "pin_salt": pin_salt,
        "pin_hash": hashed_pin,
        "vault": {}
    }
    save_data_to_file()
    print(f"[+] Success! Account created.\n[IMPORTANT] Save your 6-digit Recovery PIN: {six_digit_pin}")
    current_user_password = master_password


def open_password_vault_dashboard(username):
    global current_user_password
    while True:
        print(f"\n--- PASSWORD VAULT FOR: {username.upper()} ---")
        print("1. View Stored Passwords\n2. Add New Password\n3. Log Out")
        user_choice = input("Select an option (1-3): ").strip()

        if user_choice == '1':
            user_vault = saved_accounts[username].get("vault", {})
            if not user_vault:
                print("[*] Your password vault is empty.")
            else:
                print("\n--- YOUR SAVED PASSWORDS ---")
                for website_name, password_data in user_vault.items():
                    readable_password = decrypt_password(password_data.get('ciphertext', ''), current_user_password)
                    print(f"Website/App: {website_name}")
                    print(f"Password:    {readable_password}")

                    strength_score = 0
                    if password_data.get('len', 0) >= 8: strength_score += 1
                    if password_data.get('upper', False): strength_score += 1
                    if password_data.get('digit', False): strength_score += 1
                    if password_data.get('special', False): strength_score += 1

                    rating = "WEAK" if strength_score <= 2 else "MEDIUM" if strength_score == 3 else "STRONG"
                    print(f"Password Safety: {rating}")
                    print("-" * 30)

        elif user_choice == '2':
            website_name = input("Enter website or application name: ").strip()
            website_password = input(f"Enter the password for {website_name}: ")

            password_length = len(website_password)
            has_caps = any(char.isupper() for char in website_password)
            has_numbers = any(char.isdigit() for char in website_password)
            has_symbols = any(not char.isalnum() for char in website_password)

            scrambled_password = encrypt_password(website_password, current_user_password)

            if "vault" not in saved_accounts[username]:
                saved_accounts[username]["vault"] = {}

            saved_accounts[username]["vault"][website_name] = {
                "ciphertext": scrambled_password,
                "len": password_length,
                "upper": has_caps,
                "digit": has_numbers,
                "special": has_symbols
            }
            save_data_to_file()
            print("[+] Password saved successfully.")

        elif user_choice == '3':
            current_user_password = ""
            print("[+] Logged out safely.")
            break


def login_to_account():
    global current_user_password
    print("\n==============================")
    print("          LOGIN MENU          ")
    print("==============================")
    username = input("Enter your username: ").strip()

    if username not in saved_accounts:
        print("[-] Access Denied: Incorrect username.")
        return

    if wrong_password_counts.get(username, 0) >= 3:
        print("[-] This account is locked due to 3 wrong password attempts.")
        print("Please choose option 3 on the main menu to unlock it.")
        return

    typed_password = input("Enter your master password: ")
    password_salt = saved_accounts[username]["master_salt"]
    correct_hash = saved_accounts[username]["master_hash"]

    if hashlib.sha256((typed_password + password_salt).encode('utf-8')).hexdigest() == correct_hash:
        wrong_password_counts[username] = 0
        current_user_password = typed_password
        open_password_vault_dashboard(username)
    else:
        wrong_password_counts[username] = wrong_password_counts.get(username, 0) + 1
        remaining_tries = 3 - wrong_password_counts[username]
        print("[-] Incorrect password.")
        if remaining_tries > 0:
            print(f"[*] Warning: You have {remaining_tries} attempts remaining.")
        else:
            print("[-] Account locked. Use the recovery feature.")


def recover_locked_account():
    print("\n==============================")
    print("       ACCOUNT RECOVERY       ")
    print("==============================")
    username = input("Enter your username: ").strip()
    if username not in saved_accounts:
        print("[-] Error: Username not found.")
        return

    typed_email = input("Enter your recovery email: ").strip().lower()
    typed_pin = input("Enter your 6-digit Recovery PIN: ").strip()

    pin_salt = saved_accounts[username]["pin_salt"]
    correct_pin_hash = saved_accounts[username]["pin_hash"]

    if (typed_email != saved_accounts[username]["email"].lower()) or (
            hashlib.sha256((typed_pin + pin_salt).encode('utf-8')).hexdigest() != correct_pin_hash):
        print("[-] Verification failed. Access Denied.")
        return

    print("[+] Identity Verified.")
    print("[WARNING] Changing your password will completely wipe your old vault clean.")
    confirm = input("Do you want to continue? (yes/no): ").strip().lower()

    if confirm != 'yes':
        print("[-] Recovery cancelled.")
        return

    while True:
        new_password = input("Enter a new master password: ")
        if check_if_password_is_strong(new_password, username):
            break

    new_salt = os.urandom(16).hex()
    saved_accounts[username]["master_salt"] = new_salt
    saved_accounts[username]["master_hash"] = hashlib.sha256((new_password + new_salt).encode('utf-8')).hexdigest()

    saved_accounts[username]["vault"] = {}
    wrong_password_counts[username] = 0

    save_data_to_file()
    print("[+] Password reset successful. Your account is now unlocked.")


# Main Application loop
load_data_from_file()

while True:
    print("\n***********************************")
    print("     PERSONAL PASSWORD MANAGER     ")
    print("***********************************")
    print("1. Register Account\n2. Login to Account\n3. Forgot Password\n4. Exit")
    menu_choice = input("Choose an option (1-4): ").strip()

    if menu_choice == '1':
        register_new_account()
    elif menu_choice == '2':
        login_to_account()
    elif menu_choice == '3':
        recover_locked_account()
    elif menu_choice == '4':
        print("Closing application. Goodbye!")
        break
    else:
        print("Invalid choice. Please select 1, 2, 3, or 4.")
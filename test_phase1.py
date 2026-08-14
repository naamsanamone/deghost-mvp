import os
import shutil
import subprocess
import time

def create_fake_tool(original_exe, fake_name):
    print(f"Creating fake tool: {fake_name}...")
    fake_path = os.path.join(os.getcwd(), fake_name)
    shutil.copy2(original_exe, fake_path)
    return fake_path

def run_test():
    # Use notepad.exe as the base for our fake tools
    base_exe = r"C:\Windows\System32\notepad.exe"
    if not os.path.exists(base_exe):
        print(f"Could not find {base_exe}")
        return

    print("=== DeGhost Phase 1 Tester ===")
    print("This will launch fake processes to trigger the scanner.")
    print("Make sure server.py and scanner.py are running!")
    input("Press Enter to begin...")

    # 1. Test RAT Detection
    rat_exe = create_fake_tool(base_exe, "anydesk.exe")
    print("\n[+] Launching fake RAT (AnyDesk)...")
    rat_proc = subprocess.Popen([rat_exe])
    print("--> Check scanner terminal for 'REMOTE ACCESS TOOL DETECTED'")
    time.sleep(3)

    # 2. Test Tool Signature Database (Process Watcher)
    # The process watcher periodically checks new processes against KNOWN_TOOLS
    tool_exe = create_fake_tool(base_exe, "parakeet.exe")
    print("\n[+] Launching fake Cheat Tool (Parakeet AI)...")
    tool_proc = subprocess.Popen([tool_exe])
    print("--> Check scanner terminal for Parakeet detection.")
    time.sleep(3)

    print("\nTests launched. Close the notepad windows to clean up.")
    
    input("Press Enter to clean up the fake executables (after closing them)...")
    rat_proc.kill()
    tool_proc.kill()
    time.sleep(1)
    
    try:
        os.remove(rat_exe)
        os.remove(tool_exe)
        print("Cleanup complete.")
    except Exception as e:
        print(f"Cleanup error: {e}")

if __name__ == "__main__":
    run_test()

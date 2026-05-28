from colorama import Fore, Style, init

init(autoreset=True)

def success(msg):
    print(f"{Fore.GREEN}  [+] {msg}{Style.RESET_ALL}")

def warning(msg):
    print(f"{Fore.YELLOW}  [!] {msg}{Style.RESET_ALL}")

def error(msg):
    print(f"{Fore.RED}  [x] {msg}{Style.RESET_ALL}")

def info(msg):
    print(f"{Fore.CYAN}  [*] {msg}{Style.RESET_ALL}")

def critical(msg):
    print(f"{Fore.RED}{Style.BRIGHT}  [CRITICAL] {msg}{Style.RESET_ALL}")

def section(msg):
    print(f"\n{Fore.BLUE}{Style.BRIGHT}{'='*50}")
    print(f"  {msg}")
    print(f"{'='*50}{Style.RESET_ALL}")

def severity_color(severity):
    colors = {
        "Critical": Fore.RED + Style.BRIGHT,
        "High":     Fore.RED,
        "Medium":   Fore.YELLOW,
        "Low":      Fore.GREEN,
        "Info":     Fore.CYAN
    }
    return colors.get(severity, Fore.WHITE)
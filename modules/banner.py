from colorama import Fore, Style


BANNER = r"""
██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝ 
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗ 
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
"""


def print_banner():
    print(Fore.RED + Style.BRIGHT + BANNER)
    print(Fore.WHITE + "  Automated Reconnaissance for Ethical Hackers & Bug Bounty Hunters")
    print(Fore.YELLOW + "  v1.0.0  |  github.com/KiRom-Cy-Sec/reconx")
    print(Fore.RED + "  ⚠  For authorized use only. Always get permission first.\n")
    print(Style.RESET_ALL)

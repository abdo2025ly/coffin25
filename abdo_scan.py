
import os
import requests
import time
from rich.console import Console
from rich.prompt import Prompt
from rich.panel import Panel
from rich.align import Align
from rich.text import Text
from concurrent.futures import ThreadPoolExecutor

console = Console()

def banner():
    banner_text = r"""
          ___           ___
         (   )         (   )
  .---.   | |.-.     .-.| |    .--.
 / .-, \  | /   \   /   \ |   /    \
(__) ; |  |  .-. | |  .-. |  |  .-. ;
  .'`  |  | |  | | | |  | |  | |  | |
 / .'| |  | |  | | | |  | |  | |  | |
| /  | |  | |  | | | |  | |  | |  | |
; |  ; |  | '  | | | '  | |  | '  | |
' `-'  |  ' `-' ;  ' `-' /  '  `-' /
`.__.'_.   `.__.    `.__,'    `.__.'
"""
    title = Text("ABDO", style="bold red", justify="center")
    coffin_line = Text("⚰️ Scanning from within the coffin ⚰️", style="bold red", justify="center")
    console.print(Align.center(banner_text, vertical="top"), style="bold red")
    console.print(Align.center(title))
    console.print(Align.center(coffin_line))

def validate_bot(token, chat_id):
    try:
        response = requests.get(f"https://api.telegram.org/bot{token}/getChat?chat_id={chat_id}")
        return response.status_code == 200
    except:
        return False

def fetch_subdomains(domain):
    try:
        console.print("\n[bold yellow]🔍 Fetching subdomains...[/bold yellow]")
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        res = requests.get(url, timeout=15)
        if res.status_code != 200:
            return []
        entries = res.json()
        subdomains = set()
        for entry in entries:
            names = entry['name_value'].split('\n')
            for name in names:
                if domain in name:
                    subdomains.add(name.strip())
        return sorted(list(subdomains))
    except Exception as e:
        console.print(f"[bold red]❌ Failed to fetch subdomains: {e}[/bold red]")
        return []

def check_host(host):
    try:
        response = requests.get(f"http://{host}", timeout=5)
        if response.status_code == 200:
            return host
    except:
        pass
    return None

def scan_hosts(domain, token, chat_id):
    subdomains = fetch_subdomains(domain)
    if not subdomains:
        console.print("[bold red]❌ No hosts found.[/bold red]")
        return

    console.print(f"\n[bold green]🚀 Scanning {len(subdomains)} hosts...[/bold green]\n")
    working = []

    with ThreadPoolExecutor(max_workers=20) as executor:
        results = executor.map(check_host, subdomains)
        for result in results:
            if result:
                working.append(result)
                console.print(f"[green][+][/green] {result}")

    if working:
        with open("working_hosts.txt", "w") as f:
            for w in working:
                f.write(w + "\n")
        send_to_bot(token, chat_id)
    else:
        console.print("[bold red]❌ No live hosts with status 200 found.[/bold red]")

def send_to_bot(token, chat_id):
    try:
        with open("working_hosts.txt", 'rb') as doc:
            files = {'document': doc}
            response = requests.post(
                f"https://api.telegram.org/bot{token}/sendDocument",
                data={'chat_id': chat_id},
                files=files
            )
        if response.status_code == 200:
            console.print("\n[bold green]✅ Scan complete. Results sent to your bot.[/bold green]")
            os.system("termux-vibrate -d 400")
            Prompt.ask("\n[bold blue]🔁 Press Enter to return to the main menu[/bold blue]")
        else:
            console.print("[bold red]❌ Failed to send file to Telegram.[/bold red]")
    except Exception as e:
        console.print(f"[bold red]❌ Error sending to bot: {e}[/bold red]")

def main():
    while True:
        os.system("clear")
        banner()
        console.print("\n[bold red]1.[/bold red] Start Scan")
        console.print("[bold red]2.[/bold red] Exit\n")
        choice = Prompt.ask("[bold cyan]Choose an option[/bold cyan]")
        if choice == "1":
            token = Prompt.ask("[bold yellow]Enter your bot token[/bold yellow]")
            chat_id = Prompt.ask("[bold yellow]Enter your chat ID[/bold yellow]")
            console.print("\n[bold magenta]⏳ Validating...[/bold magenta]")
            if validate_bot(token, chat_id):
                domain = Prompt.ask("[bold cyan]Enter domain to scan[/bold cyan] (example: libyana.ly)")
                scan_hosts(domain, token, chat_id)
            else:
                console.print("[bold red]❌ Invalid token or chat ID.[/bold red]")
                time.sleep(2)
        elif choice == "2":
            console.print("\n[bold green]☠️ The coffin has been successfully sealed. Goodbye![/bold green]\n")
            break
        else:
            console.print("[bold red]Invalid option.[/bold red]")

if __name__ == "__main__":
    main()

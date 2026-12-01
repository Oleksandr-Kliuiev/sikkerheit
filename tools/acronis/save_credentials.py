"""Save existing Acronis API client credentials locally. No registration, activation or network."""
import getpass
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from settings import guid, no_links, private_parent, save_new

DESTINATION = HERE.parents[1] / '.dev/acronis/credentials.json'


def main():
    try:
        if len(sys.argv) != 1 or not sys.stdin.isatty() or not sys.stderr.isatty():
            raise ValueError()
        no_links(DESTINATION)
        DESTINATION.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        private_parent(DESTINATION)
        client_id = guid(getpass.getpass('Existing Acronis client ID (hidden): '))
        secret = getpass.getpass('Existing Acronis client secret (hidden): ')
        if not 1 <= len(secret) <= 4096 or any(ord(c) < 33 or ord(c) > 126 for c in secret):
            raise ValueError()
        save_new(DESTINATION, {'clientId': client_id, 'clientSecret': secret})
        print('Existing credentials saved locally (0600). No API requests, registration or activation performed.')
        return 0
    except (Exception, KeyboardInterrupt):
        print('Stopped. Values are not logged; existing files are never replaced. Use an interactive POSIX terminal.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

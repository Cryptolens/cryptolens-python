"""Verify the signature of a Devolens activation file offline."""

import argparse
import sys
from pathlib import Path

from licensing.models import LicenseKey


# Trusted ML-DSA-44 public key, independent of the file being verified.
PUBLIC_KEY = (
    "MIIFMjALBglghkgBZQMEAxEDggUhACbLmpP2CqfDcyPzaSMCouLdnvtPyQbNt7gi0AkRKRzU4Db1"
    "8ev47rtSHWI45+/zePR0Zfzduj6PDY3VZs7PsJQpOwlYKtitA6Ch/Hd/A9QRS0OAiPnTQzQrItKK"
    "BPpgnEpMSv4W6jhab3EDvRbYJ6Whtmw44/YuLvKRsE4MgTSxM0BDSQ4PSzEIA1it9+Y/7kX3ePL1"
    "WjTrfTwvh5Gv7LVyC4vt8glYB95UqSOZ3DDj0dkLyYOjGCFV82C9xZOdLtYmQTksbY9OhrtQ6I5w"
    "VZVAYgsNvDxUIWMQL5Zo4NxzJ3huwIML2iIthhwCr2HfKpmNslDPxWclDjY0OLp6I8DuELKjzKFj"
    "5unJlHqen3rIdlNB4SYshZCH2NpzG0JjhNcTkhZuW6SGSGo32ykv1/2N8HYBaDfoPgY6kTdSIo0V"
    "tIBcZzgGtWnvimsEHmLgBbu6jfXqUPQG4kLMd5bJlAe4ddS7LzAcNAvKcCjGk+YWzPnS90eHn0DS"
    "cANpWsG7KCMooPY2kmNbGD8FL0M7U5q9rneNa3QzSQiRw0LsqHXHaxQJVTfW4Tl3YpKV+k4B7p3+"
    "DnCfuE5q5zvg1Q3OTqbaaGf7N4VlHBJxcu2DvgYdz+JEO1STTj0pZFEmX8hGrj75wkanfoY4NOyq"
    "ny27bJ66vhzrsVs2+8W4xguEhEGxCWOF/tUYY6oNq5Eat1QUjli4IfwLH2YyO3zt41uZAtXHGCCg"
    "i3vPYEDFhHwbY4g/xMy9VxiJY6OwOOWiJT3IVNlLoE5ZR7lHYJ2rh3lQ8scXMmQKtkX+B0bY3SH5"
    "Cqq8PSPcJJ2OCHuvJjCsTFrRm3MY1anqeEBF5Yp1Z9qZYbB9kaHPEHLNPkm6z3QlmN+smgitNUyB"
    "IoeL1Hi+0OjdDMloXTXAd4BTJ2GXJfEqfvrB6qzpH59DhkX1xWqrZswm+rzczTXWbx1u9+MZkLFF"
    "GbhMkMc7oLf26xW53IWaa5ne1hQcTdNndHqinZ8dv2rg92+XDxW3mbjckafeh4/jAWnHH/fblrS5"
    "DfzPqTsDuRqxaICvFS8pqo/GCR9AabZwgzDVAWumB+PB5vIEl5Ba952urVoWnqxm2cYYuxOgxiqc"
    "e1yBkSlnhjYGnletLpWhmdwVJIfETiRk9NQPhERFTosDdXZJuBmVapma0C1v2xqsXCpSurpTXJTI"
    "T4y5pvoiZUB/XbDxV9FXqRD72Ts1r4jG/PGFlJjxvryCq0ehyNRCEelytPRoYrILjbLPhqrNIIA+"
    "OkgiR/Ls/uOG8BCA0bR6SZR5tY+s4wlVH0Q7/Fc5/LhyRwEtWJDOggl+AYyOO9b64lvc52C9aPrZ"
    "xmzBmCveC/Y9TuXVoXIkjRqRsvYT/BIzVjJKJXHgBaz4AdZYI9bWWr1gKccYMBwtbgmoxKbzFCqJ"
    "GIfUpiBZ4fgu5hRORa9nfkNzfE2K+bEV41TUzuetmV99OtC1UgbSAHvwxB3alWJs01fjtIFS/Bz2"
    "RMx6KA6ENzmBff8fbLlOKCMavDCn+wttFQGMehlrXL35QWO/UyxOgB8iu6fS6XMsvdFZRlCjvnWT"
    "rnLJmDn7AA/bj9So0IkjhWDSge00VnSgo/wfQ3skBLG/8Ykc2Aetxy4WfWNcjJrd7fen7Yz76S/4"
    "p8Za/6KUEM46jCz6xdgIWXmTHTeE9oGk+wr5Q7F2xuHllKTV6e+HGgoyQQKMtXoYx6tUYumhBNzx"
    "yJPHRjMm9XiziiNwIJydLvd8OmCUvBc="
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "filename", nargs="?", default="ActivationFile-MlDsa (3).skm",
        help="Activation file relative to this script (default: ActivationFile-MlDsa (3).skm)",
    )
    args = parser.parse_args()
    path = Path(__file__).resolve().parent / args.filename

    try:
        contents = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as error:
        sys.exit(f"Could not read {path}: {error}")

    license_key = LicenseKey.load_from_string(PUBLIC_KEY, contents)
    if license_key is None:
        sys.exit(f"Verification failed for {path.name}. Check the activation file and public key.")

    print(f"ML-DSA-44 signature verified for {path.name}.")
    print(f"Product ID: {license_key.product_id}")
    if license_key.expires is not None:
        print(f"Expires: {license_key.expires}")
    if license_key.block is not None:
        print(f"Blocked: {license_key.block}")


if __name__ == "__main__":
    main()

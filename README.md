# Devolens Python SDK for Software Licensing

[![Total PyPI downloads](https://pepy.tech/badge/licensing)](https://pepy.tech/project/licensing)

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you license Python applications, plugins and libraries.

## Supported licensing models

- Activate license keys and limit each license to a set number of devices.
- Enable paid features, offer time-limited trials and check subscription expiry dates.
- Verify a saved license offline or use [floating licenses](#floating-licenses) to limit concurrent use.
- [Deduct credits](#usage-based-licensing) for individual operations and [track which features customers use](#feature-usage).

[Installation](#installation) | [Key verification](#key-verification) | [Python API reference](https://help.cryptolens.io/api/python/)

## Installation

### Python 3

```sh
pip install "licensing>=0.57"
```

> For legacy environments, see the [Python 2 and IronPython instructions](#python-2).

## Quickstart

### Key verification

This example activates a license on one computer. Sign in to the Devolens account that owns the product.

1. Open your product on the [Products page](https://app.cryptolens.io/Product) and copy its ID into `product_id`. For `key`, use a test license with **Maximum Number of Machines** set to `1`.
2. [Create an access token](https://app.cryptolens.io/User/AccessToken#/newtoken) with **Activate** permission. Assign it to `auth`.
3. You can find your public key under **License Signing Keys** in [Account Security](https://app.cryptolens.io/Security#license-signing-keys).
   - **RSA** — Copy the RSA public key in XML format. If you don’t have one yet, select **Create key**.
   - **ML-DSA-44** — Copy the one-line ML-DSA Publisher Public Key or use the contents of the PEM file. This requires Python 3.6 or later.

Paste the key into `public_key` in the example below.

```python
from licensing.methods import Key, Helpers
from licensing.models import LicenseKey

public_key = "YOUR_PUBLIC_KEY"
auth = "YOUR_ACTIVATE_ACCESS_TOKEN"

result = Key.activate(
    token=auth,
    public_key=public_key,
    product_id=3349,
    key="ICVLD-VVSZR-ZTICT-YKGXL",
    machine_code=Helpers.GetMachineCode(v=2)
)

if result[0] is None or not Helpers.IsOnRightMachine(result[0], v=2):
    print("Activation or device check failed: {0}".format(result[1]))
else:
    # Apply your remaining license checks before enabling features.
    print("Activation successful.")
    license_key = result[0]
    print("Feature 1: " + str(license_key.f1))
    print("License expires: " + str(license_key.expires))
```

If **Maximum Number of Machines** is `0`, you can use the license on any number of computers. Devolens skips device registration in this case, so you can omit the `Helpers.IsOnRightMachine` check.

For subscriptions, check the expiration date. If you sell several editions, check which features the license includes. See the [key verification guide](https://help.cryptolens.io/examples/key-verification) for details.

> With `licensing` 0.57 or later, use `public_key` with `Key.activate`, `Key.get_key` and `LicenseKey.load_from_string`. Existing calls using `rsa_pub_key` still work. Pass only one of these keywords per call.

## Common use cases

- **Desktop applications.** Activate a license on first launch and [verify it offline](#offline-activation-savingloading-licenses) on later launches.
- **Feature-based licensing.** Offer Basic and Pro editions of your Python application or library. Check `license_key.f1` before enabling a Pro feature.
- **Floating licenses.** Let a team [share a limited number of seats](#floating-licenses) across multiple computers.
- **Hardware-based licensing.** Tie a license to a device by using a unique identifier, such as a scientific instrument’s serial number, as the machine code.
- **Usage-based licensing.** [Deduct a credit](#usage-based-licensing) each time a customer processes a dataset or generates a report.
- **Feature usage analytics.** [Record events](#feature-usage) to see which features your customers use and how often.

## Licensing examples

### Offline activation (saving/loading licenses)

Once activation and the device check succeed, save the signed license in the `else` block of the [activation example](#key-verification).

```python
with open('licensefile.skm', 'w') as f:
    f.write(license_key.save_as_string())
```

On the next launch, load the file with the same public key. The `30` in this example tells the SDK to reject signatures older than 30 days. Omit this argument if you don’t need an age limit. Check the license expiration date separately.

```python
with open('licensefile.skm', 'r') as f:
    license_key = LicenseKey.load_from_string(public_key, f.read(), 30)

    if license_key is None or not Helpers.IsOnRightMachine(license_key, v=2):
        print("The saved license is invalid, too old or for another machine.")
    else:
        print("Feature 1: " + str(license_key.f1))
        print("License expires: " + str(license_key.expires))
```

Before granting access, check that the product ID and license key match the ones you expect. If the computer never connects to the internet, see [offline verification](https://help.cryptolens.io/examples/offline-verification).

### Floating licenses

This [floating license example](https://help.cryptolens.io/licensing-models/floating) reserves a seat for five minutes. Renew it with the same machine code before the lease expires. If the lease expires, stop using the licensed features.

The example allows one extra seat above the license limit. To enforce the exact limit, set `max_overdraft=0` and `allow_overdraft=False`.

```python
from licensing.methods import Key, Helpers

public_key = "YOUR_PUBLIC_KEY"
auth = "YOUR_ACTIVATE_ACCESS_TOKEN"

result = Key.activate(
    token=auth,
    public_key=public_key,
    product_id=3349,
    key="ICVLD-VVSZR-ZTICT-YKGXL",
    machine_code=Helpers.GetMachineCode(v=2),
    floating_time_interval=300,
    max_overdraft=1
)

if result[0] is None or not Helpers.IsOnRightMachine(result[0], is_floating_license=True, allow_overdraft=True, v=2):
    print("An error occurred: {0}".format(result[1]))
else:
    license_key = result[0]
    print("Feature 1: " + str(license_key.f1))
    print("License expires: " + str(license_key.expires))
```

### Create Trial Key (verified trial)

A [verified trial](https://help.cryptolens.io/examples/verified-trials) is tied to a device. You can choose which features to include in your product’s [feature definitions](https://help.cryptolens.io/web-interface/feature-definitions). Use the same product ID and machine code when you create and activate the trial key.

```python
from licensing.methods import Key, Helpers

product_id = 3941
machine_code = Helpers.GetMachineCode(v=2)
trial_key = Key.create_trial_key("YOUR_CREATE_TRIAL_KEY_ACCESS_TOKEN", product_id, machine_code)

if trial_key[0] is None:
    raise SystemExit("Could not create the trial key: {0}".format(trial_key[1]))

public_key = "YOUR_PUBLIC_KEY"
auth = "YOUR_ACTIVATE_ACCESS_TOKEN"

result = Key.activate(
    token=auth,
    public_key=public_key,
    product_id=product_id,
    key=trial_key[0],
    machine_code=machine_code
)

if result[0] is None or not Helpers.IsOnRightMachine(result[0], v=2):
    print("An error occurred: {0}".format(result[1]))
else:
    license_key = result[0]
    print("Feature 1: " + str(license_key.f1))
    print("License expires: " + str(license_key.expires))
```

### Usage-based licensing

Suppose a customer buys 100 report exports. Create an integer data object called `credits` on their license and set it to `100`.

For this example and the next, use your product ID for `product_id` and the customer’s license key for `customer_key`.

[Create an access token](https://app.cryptolens.io/User/AccessToken#/newtoken) with **Decrement Int Value** permission and set **Key Lock** to `-1`. Assign the token to `usage_token`.

```python
from licensing.methods import Data

result, message = Data.decrement_int_value_to_key(
    token=usage_token, product_id=product_id, key=customer_key,
    name="credits", int_value=1, enable_bound=True, bound=0
)
if result is None:
    raise RuntimeError(message or "Could not deduct an export credit")
```

Start the export only after you’ve deducted a credit. The lower bound keeps the balance from going below zero. The [usage-based licensing guide](https://help.cryptolens.io/licensing-models/usage-based) explains how to add more credits.

### Feature usage

To count completed exports, send a [feature usage event](https://help.cryptolens.io/examples/data-collection) after each successful export. This leaves the credit balance unchanged.

[Create an access token](https://app.cryptolens.io/User/AccessToken#/newtoken) with **Register Event** permission and assign it to `event_token`.

```python
from licensing.methods import AI

recorded, message = AI.register_event(
    token=event_token, product_id=product_id, key=customer_key,
    feature_name="Export", event_name="Completed"
)
if not recorded:
    print(message)
```

### Usage analytics

Use the `AI` reporting methods on your backend to review activity across licenses. The aggregate methods return `(items, message)`. Each item uses the field names from the Web API.

```python
from licensing.methods import AI

result = AI.get_daily_aggregates(
    token="ACCESS_TOKEN_WITH_USAGE_ANALYTICS_PERMISSION",
    product_id=3349,
    start="2026-05-01",
    end="2026-05-31"
)

if result[0] is None:
    print("An error occurred: {0}".format(result[1]))
else:
    for aggregate in result[0]:
        print(aggregate["date"], aggregate["totalRequestsLogged"])
```

You can use the same pattern with these methods.

* `AI.get_daily_aggregates`
* `AI.get_daily_country_aggregates`
* `AI.get_key_usage_summaries`
* `AI.get_key_devices`
* `AI.get_license_activity_buckets`

The two reports below return `(report, message)`. The `report` dictionary contains the licenses and pagination details.

* `AI.get_floating_capacity_licenses(token, product_id, interval_start_utc, min_utilization_percent=90)` finds licenses using at least 90% of their floating seats. Supply the start of a 30-minute UTC interval in Unix seconds. Omit `capacity_mode` to include licenses below, at, and above their seat limit.
* `AI.get_expiring_licenses(token, window="90d", last_seen_days=30)` finds licenses expiring in the next 90 days whose last recorded API activity was more than 30 days ago. Follow `report["pageActivity"]["nextPage"]` until it is `None`, even if a page has no matches.

## Advanced configuration

### License server or custom endpoint

Set `HelperMethods.server_address` before the first API call. Include `/api/` at the end of the address.

```python
from licensing.internal import HelperMethods

HelperMethods.server_address = "http://localhost:8080/api/"
```

### Other settings

#### Proxy

To use your operating system’s proxy settings, import `HelperMethods` from `licensing.internal` and set this option before the first API call.

```python
HelperMethods.proxy_experimental = True
```

#### SSL verification

Keep certificate verification enabled. If Python cannot find a trusted certificate bundle, see [Possible errors](#possible-errors).

### Python 2

For legacy hosts, copy [cryptolens_python2.py](cryptolens_python2.py) into your project. This version supports RSA. Replace the Python 3 imports with the following line.

```python
from cryptolens_python2 import *
```

In the quickstart, pass `rsa_pub_key=public_key` to `Key.activate`. The Python 2 helpers don’t take a `v` argument, so use `Helpers.GetMachineCode()` and `Helpers.IsOnRightMachine(result[0])`.

For Revit plugins running IronPython 2.7.3 or earlier, add this line immediately after the import.

```python
HelperMethods.ironpython2730_legacy = True
```

### Possible errors

If the API returns an error, see the [troubleshooting guide](https://help.cryptolens.io/faq/index#troubleshooting-api-errors).

#### Expiration date outside the supported range

If Python can’t convert the expiration timestamp to a `datetime`, the date may be outside the range your system supports. For a perpetual license, pick a date within that range and check your [automatic blocking settings](https://help.cryptolens.io/faq/index#blocking-expired-licenses). Only enforce the expiration date for time-limited licenses.

#### Certificate verification failed

If you see `CERTIFICATE_VERIFY_FAILED`, check which certificates your Python installation trusts. To use the certificate bundle from `certifi`, install the package and set the path before the first API call.

```python
import os
import certifi
os.environ['SSL_CERT_FILE'] = certifi.where()
```

For Python installations on macOS, see the [certificate installation instructions](https://github.com/Cryptolens/cryptolens-python/issues/65).

## Using ML-DSA with the Devolens License Server

Install `licensing` and import `licensing.mldsa`. On Python 3.6 or later, the SDK can verify ML-DSA signatures without additional packages.

Use `activate` or `get_key` to request a license. If your License Server signs responses locally, you can find its response public key in the [License Server configuration](https://app.cryptolens.io/Extensions/LicenseServer). To verify a saved response offline, pass the trusted key as PEM bytes, the expected product ID and the license key to `verify`.

To request an ML-DSA signature, include `LicenseFormat=MLDsaV1` in the form data for `Activate` or `GetKey`. After verification, check the device, lease and expiration date as needed. If you use RSA, you can keep your existing SDK calls.

## Hosted ML-DSA licenses

Use `Key.activate` to register a device or `Key.get_key` to look up a license without activating it. Both methods return a `LicenseKey` and a message. If verification fails, the first value is `None`.

For the lookup below, open [Account Security](https://app.cryptolens.io/Security#license-signing-keys) and copy the **ML-DSA Publisher Public Key** under **License Signing Keys**. You’ll also need an [access token](https://app.cryptolens.io/User/AccessToken#/newtoken) with **Get Key** permission.

```python
from licensing.methods import Key

public_key = "YOUR_ONE_LINE_ML_DSA_44_PUBLIC_KEY"
auth = "YOUR_GET_KEY_ACCESS_TOKEN"

license_key, message = Key.get_key(
    token=auth,
    public_key=public_key,
    product_id=3349,
    key="ICVLD-VVSZR-ZTICT-YKGXL"
)

if license_key is None:
    print("Could not verify the license.", message)
else:
    print("Signature verified for product", license_key.product_id)
```

To load a saved response or activation file, call `LicenseKey.load_from_string(public_key, saved_license)`. If it returns `None`, verification failed. Otherwise, check the product ID and license key, then apply any other [license checks](https://help.cryptolens.io/examples/key-verification#does-a-successful-api-response-mean-the-license-is-valid) your application requires.

If you prefer a dictionary of verified claims, use `licensing.mldsa.activate_hosted` or `licensing.mldsa.get_hosted_key`.

## Choose the signature algorithm in configuration

`KeyClient` in `licensing.configured` uses RSA by default. For ML-DSA-44, use `KeyClient(public_key, signature_algorithm="ml-dsa-44")`. Both `activate` and `get_key` return a dictionary of verified claims.

For an on-premises installation, set `server_url` to the local License Server address, such as `http://licenses.internal:8080`. Use the server’s response public key when it signs a response locally. If it forwards a response signed by Devolens, use the publisher public key. After verification, check any device, lease and expiry restrictions.

### Verifying ML-DSA activation files

Open [Account Security](https://app.cryptolens.io/Security#license-signing-keys) and look under **License Signing Keys**. Select **Download PEM** next to **ML-DSA Publisher Public Key**.

Call `mldsa.verify_activation_file` with the path to the `.skm` file, the contents of the PEM file, the expected product ID and the license key. The method accepts files up to 8 MiB and returns the verified license claims.

## Integration guides

The [Autodesk Maya plugin guide](https://cryptolens.io/2019/07/autodesk-maya-plugin-software-licensing/) covers an older version of Maya. Use the SDK that matches the Python version bundled with your installation.

## AI-assisted integration

Use the [Devolens skills](https://help.cryptolens.io/getting-started/build-with-ai) with your coding assistant to add activation or offline verification to a Python project. The [Devolens MCP server](https://help.cryptolens.io/getting-started/mcp) lets an assistant work with your account using the permissions you grant.

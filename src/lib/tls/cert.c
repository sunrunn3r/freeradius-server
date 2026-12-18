/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/**
 * $Id$
 *
 * @file tls/cert.c
 * @brief Functions to work with certificates.
 *
 * @copyright 2021 Arran Cudbard-Bell (a.cudbardb@freeradius.org)
 */
RCSID("$Id$")
USES_APPLE_DEPRECATED_API	/* OpenSSL API has been deprecated by Apple */

#ifdef WITH_TLS
#define LOG_PREFIX "tls"
#include <freeradius-devel/util/strerror.h>
#include <freeradius-devel/util/talloc.h>

#include "cert.h"
#include "utils.h"

#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/crypto.h>

/** Check if a certificate is currently valid
 *
 * @param[out] not_before_p	Where to write the not before time.  May be NULL.
 * @param[out] not_after_p	Where to write the not after time.  May be NULL.
 * @param[in] cert		The Certificate to validate.
 * @return
 *	- -1 if we can't parse the notBefore or notAfter values in the cert.
 *	- -2 if the cert has expired (not_before_p, not_after_p still populated).
 *	- -3 if the cert is not yet valid (not_before_p, not_after_t still populated).
 */
int fr_tls_cert_is_valid(fr_unix_time_t *not_before_p, fr_unix_time_t *not_after_p, X509 *cert)
{
	fr_time_t	now = fr_time();
	time_t		not_before, not_after;

	/*
	 *	If the cert has a mangled notAfter or
	 *	notBefore timestamps then always fail,
	 *	no matter what the verify mode.
	 */
	if (fr_tls_utils_asn1time_to_epoch(&not_after, X509_get0_notAfter(cert)) < 0) {
		fr_strerror_const_push("Failed parsing notAfter time in certificate");
		return -1;
	}
	if (fr_tls_utils_asn1time_to_epoch(&not_before, X509_get0_notBefore(cert)) < 0) {
		fr_strerror_const_push("Failed parsing notBefore time in certificate");
		return -1;
	}

	if (not_before_p) *not_before_p = fr_unix_time_from_time(not_before);
	if (not_after_p) *not_after_p = fr_unix_time_from_time(not_after);

	/*
	 *	Check the cert hasn't expired
	 */
	if (fr_time_lt(fr_time_from_sec(not_after), now)) {
		fr_strerror_printf("Certificate has expired.  "
				   "Validity period (notAfter) ends %pV, current time is %pV",
				   fr_box_date(fr_unix_time_from_time(not_after)), fr_box_date(fr_time_to_unix_time(now)));
		return -2;
	}

	/*
	 *	Check the cert's validity period
	 *	has started.
	 */
	if (fr_time_gt(fr_time_from_sec(not_before), now)) {
		fr_strerror_printf("Certificate is not yet valid.  "
				   "Validity period (notBefore) starts %pV, current time is %pV",
				   fr_box_date(fr_unix_time_from_time(not_before)), fr_box_date(fr_time_to_unix_time(now)));
		return -3;
	}

	return 0;
}
/** The kinds of identity which fr_tls_cert_identity_match() checks
 *
 */
typedef enum {
	CERT_IDENTITY_INVALID = 0,
	CERT_IDENTITY_DNS,					//!< A dNSName in the subjectAltName.
	CERT_IDENTITY_IP,					//!< An iPAddress in the subjectAltName.
	CERT_IDENTITY_EMAIL,					//!< An rfc822Name in the subjectAltName.
	CERT_IDENTITY_CN,					//!< The last commonName of the subject.
	CERT_IDENTITY_SHA256					//!< The SHA-256 hash of the DER certificate.
} cert_identity_type_t;

static struct {
	char const		*prefix;
	size_t			len;
	cert_identity_type_t	type;
} const cert_identity_prefixes[] = {
	{ "dns:", 4,	CERT_IDENTITY_DNS },
	{ "ip:", 3,	CERT_IDENTITY_IP },
	{ "email:", 6,	CERT_IDENTITY_EMAIL },
	{ "cn:", 3,	CERT_IDENTITY_CN },
	{ "sha256:", 7,	CERT_IDENTITY_SHA256 },
};

/** Decode the hex of a SHA-256 fingerprint, which may have a ':' between the octets
 *
 * @return
 *	- 0 on success.
 *	- -1 if the fingerprint is not 32 octets of hex.
 */
static int cert_fingerprint_decode(uint8_t out[static SHA256_DIGEST_LENGTH], char const *hex)
{
	char const	*p = hex;
	size_t		i;

	for (i = 0; i < SHA256_DIGEST_LENGTH; i++) {
		int hi, lo;

		if ((i > 0) && (*p == ':')) p++;

		hi = OPENSSL_hexchar2int((unsigned char) p[0]);
		if (hi < 0) return -1;

		lo = OPENSSL_hexchar2int((unsigned char) p[1]);
		if (lo < 0) return -1;

		out[i] = (uint8_t) ((hi << 4) | lo);
		p += 2;
	}

	return (*p == '\0') ? 0 : -1;
}

/** Split an identity into its type and its value
 *
 */
static cert_identity_type_t cert_identity_split(char const **value, char const *identity)
{
	size_t i;

	for (i = 0; i < NUM_ELEMENTS(cert_identity_prefixes); i++) {
		if (strncasecmp(identity, cert_identity_prefixes[i].prefix, cert_identity_prefixes[i].len) != 0) continue;

		*value = identity + cert_identity_prefixes[i].len;
		return cert_identity_prefixes[i].type;
	}

	return CERT_IDENTITY_INVALID;
}

/** Check the syntax of an identity which a certificate must have
 *
 * An identity is a type, a colon, and a value:
 *
 * - `dns:<name>`    a dNSName in the subjectAltName.  The name has no wildcards, and wildcards in the
 *                   certificate are not expanded.
 * - `ip:<address>`  an iPAddress in the subjectAltName.
 * - `email:<addr>`  an rfc822Name in the subjectAltName.
 * - `cn:<text>`     the last (most specific) commonName of the subject, compared exactly.
 * - `sha256:<hex>`  the SHA-256 hash of the certificate, in hex, with or without a ':' between the octets.
 *
 * @param[in] identity	to check.
 * @return
 *	- 0 if the identity is valid.
 *	- -1 if it is not, with the reason in fr_strerror().
 */
int fr_tls_cert_identity_check(char const *identity)
{
	char const	*value = NULL;
	uint8_t		digest[SHA256_DIGEST_LENGTH];

	switch (cert_identity_split(&value, identity)) {
	case CERT_IDENTITY_INVALID:
		fr_strerror_printf("Certificate identity \"%s\" must start with dns:, ip:, email:, cn: or sha256:",
				   identity);
		return -1;

	case CERT_IDENTITY_DNS:
		if (!*value || strchr(value, '*')) {
			fr_strerror_printf("Certificate identity \"%s\" must have a DNS name, without wildcards",
					   identity);
			return -1;
		}
		break;

	case CERT_IDENTITY_IP:
	{
		ASN1_OCTET_STRING *ip;

		ip = a2i_IPADDRESS(value);
		if (!ip) {
			ERR_clear_error();
			fr_strerror_printf("Certificate identity \"%s\" must have an IPv4 or IPv6 address", identity);
			return -1;
		}
		ASN1_OCTET_STRING_free(ip);
	}
		break;

	case CERT_IDENTITY_EMAIL:
		if (!*value || !strchr(value, '@')) {
			fr_strerror_printf("Certificate identity \"%s\" must have an email address", identity);
			return -1;
		}
		break;

	case CERT_IDENTITY_CN:
		if (!*value) {
			fr_strerror_printf("Certificate identity \"%s\" must have a common name", identity);
			return -1;
		}
		break;

	case CERT_IDENTITY_SHA256:
		if (cert_fingerprint_decode(digest, value) < 0) {
			fr_strerror_printf("Certificate identity \"%s\" must have 32 octets of hex", identity);
			return -1;
		}
		break;
	}

	return 0;
}

/** Whether the last commonName of the subject is exactly `cn`
 *
 */
static bool cert_cn_match(X509 const *cert, char const *cn)
{
	X509_NAME const		*subject = X509_get_subject_name(cert);
	X509_NAME_ENTRY const	*entry;
	unsigned char		*utf8 = NULL;
	int			i, last = -1, len;
	bool			match;

	if (!subject) return false;

	while ((i = X509_NAME_get_index_by_NID(subject, NID_commonName, last)) >= 0) last = i;
	if (last < 0) return false;

	entry = X509_NAME_get_entry(subject, last);
	if (!entry) return false;

	len = ASN1_STRING_to_UTF8(&utf8, X509_NAME_ENTRY_get_data(entry));
	if (len < 0) {
		ERR_clear_error();
		return false;
	}

	/*
	 *	A NUL in the name makes the lengths differ, so it never matches.
	 */
	match = ((size_t) len == strlen(cn)) && (memcmp(utf8, cn, (size_t) len) == 0);
	OPENSSL_free(utf8);

	return match;
}

/** Whether a subjectAltName entry is the identity which we want
 *
 * The entries are compared exactly, as OpenSSL's X509_check_*() functions are deprecated.  A DNS name
 * and the domain of an email address are compared without regard to case.  A '*' in the certificate is
 * just a character, so wildcards never match.  An entry with an embedded NUL never matches, as the lengths
 * differ.
 */
static bool cert_san_match(GENERAL_NAME const *gen, cert_identity_type_t type, char const *value,
			   ASN1_OCTET_STRING const *ip)
{
	ASN1_STRING const	*str;
	unsigned char const	*data;
	size_t			len, value_len = strlen(value);
	char const		*at;

	switch (type) {
	case CERT_IDENTITY_DNS:
		if (gen->type != GEN_DNS) return false;
		str = gen->d.dNSName;
		break;

	case CERT_IDENTITY_EMAIL:
		if (gen->type != GEN_EMAIL) return false;
		str = gen->d.rfc822Name;
		break;

	case CERT_IDENTITY_IP:
		if (gen->type != GEN_IPADD) return false;
		return (fr_tls_asn1_string_length(gen->d.iPAddress) == fr_tls_asn1_string_length(ip)) &&
		       (memcmp(ASN1_STRING_get0_data(gen->d.iPAddress), ASN1_STRING_get0_data(ip),
			       fr_tls_asn1_string_length(ip)) == 0);

	default:
		return false;
	}

	data = ASN1_STRING_get0_data(str);
	len = fr_tls_asn1_string_length(str);
	if (!data || (len != value_len)) return false;

	if (type == CERT_IDENTITY_DNS) return (strncasecmp((char const *) data, value, len) == 0);

	/*
	 *	The local part of an email address is case sensitive, and the domain is not.
	 */
	at = strrchr(value, '@');
	if (!at) return false;
	len = (size_t) (at - value);

	return (memcmp(data, value, len + 1) == 0) &&
	       (strncasecmp((char const *) data + len + 1, at + 1, value_len - len - 1) == 0);
}

/** Check whether a certificate has an identity
 *
 * @param[in] cert	to check, usually the peer's leaf certificate, which has already been verified.
 * @param[in] identity	as described for fr_tls_cert_identity_check().
 * @return
 *	- 1 if the certificate has the identity.
 *	- 0 if it does not.
 *	- -1 if the identity is invalid, or on internal error, with the reason in fr_strerror().
 */
int fr_tls_cert_identity_match(X509 *cert, char const *identity)
{
	char const		*value = NULL;
	cert_identity_type_t	type;
	uint8_t			want[SHA256_DIGEST_LENGTH], got[EVP_MAX_MD_SIZE];
	unsigned int		got_len = 0;
	GENERAL_NAMES		*sans;
	ASN1_OCTET_STRING	*ip = NULL;
	int			i, ret = 0;

	if (fr_tls_cert_identity_check(identity) < 0) return -1;

	type = cert_identity_split(&value, identity);
	switch (type) {
	case CERT_IDENTITY_CN:
		return cert_cn_match(cert, value) ? 1 : 0;

	case CERT_IDENTITY_SHA256:
		(void) cert_fingerprint_decode(want, value);	/* checked above */

		if ((X509_digest(cert, EVP_sha256(), got, &got_len) != 1) || (got_len != SHA256_DIGEST_LENGTH)) {
			ERR_clear_error();
			fr_strerror_const("Failed hashing the certificate");
			return -1;
		}

		return (CRYPTO_memcmp(want, got, SHA256_DIGEST_LENGTH) == 0) ? 1 : 0;

	case CERT_IDENTITY_IP:
		ip = a2i_IPADDRESS(value);
		if (!ip) {
			ERR_clear_error();
			fr_strerror_printf("Failed parsing certificate identity \"%s\"", identity);
			return -1;
		}
		break;

	default:
		break;
	}

	sans = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
	if (sans) {
DIAG_OFF_OPTIONAL(used-but-marked-unused)	/* fix spurious warnings for sk macros */
		for (i = 0; i < sk_GENERAL_NAME_num(sans); i++) {
			if (cert_san_match(sk_GENERAL_NAME_value(sans, i), type, value, ip)) {
				ret = 1;
				break;
			}
		}
DIAG_ON_OPTIONAL(used-but-marked-unused)
		GENERAL_NAMES_free(sans);
	}
	ERR_clear_error();

	ASN1_OCTET_STRING_free(ip);

	return ret;
}

/** Check whether a certificate has any one of a list of identities
 *
 * @param[out] matched		the identity which matched.  May be NULL.
 * @param[in] cert		to check.
 * @param[in] identities	a talloc array of identities, as described for fr_tls_cert_identity_check().
 * @return
 *	- 1 if the certificate has one of the identities.
 *	- 0 if it has none of them, or the list is empty.
 *	- -1 if an identity is invalid, or on internal error, with the reason in fr_strerror().  Earlier
 *	  identities in the list may still have matched, but none did.
 */
int fr_tls_cert_identity_match_any(char const **matched, X509 *cert, char const * const *identities)
{
	size_t	i, num;
	int	ret = 0;

	if (matched) *matched = NULL;
	if (!identities) return 0;

	num = talloc_array_length(identities);
	for (i = 0; i < num; i++) {
		switch (fr_tls_cert_identity_match(cert, identities[i])) {
		case 1:
			if (matched) *matched = identities[i];
			return 1;

		case 0:
			break;

		default:
			ret = -1;
			break;
		}
	}

	return ret;
}
#endif

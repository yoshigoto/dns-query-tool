// Snapshot of the IANA registries, last updated 2026-12-03 (algorithms) and 2026-01-13 (digests).
const DNSSEC_ALGORITHMS = {
    0: ['DELETE DS', null, null, null, null],
    2: ['Diffie-Hellman', null, null, null, null],
    1: ['RSA/MD5', 'MUST NOT', 'MUST NOT', 'MUST NOT', 'MUST NOT'],
    3: ['DSA', 'MUST NOT', 'MUST NOT', 'MUST NOT', 'MUST NOT'],
    5: ['RSA/SHA-1', 'NOT RECOMMENDED', 'RECOMMENDED', 'NOT RECOMMENDED', 'MUST'],
    6: ['DSA-NSEC3-SHA1', 'MUST NOT', 'MUST NOT', 'MUST NOT', 'MUST NOT'],
    7: ['RSA/SHA-1-NSEC3-SHA1', 'NOT RECOMMENDED', 'RECOMMENDED', 'NOT RECOMMENDED', 'MUST'],
    8: ['RSA/SHA-256', 'RECOMMENDED', 'RECOMMENDED', 'MUST', 'MUST'],
    10: ['RSA/SHA-512', 'NOT RECOMMENDED', 'RECOMMENDED', 'NOT RECOMMENDED', 'MUST'],
    12: ['GOST R 34.10-2001 (deprecated)', 'MUST NOT', 'MAY', 'MUST NOT', 'MAY'],
    13: ['ECDSA P-256 with SHA-256', 'RECOMMENDED', 'RECOMMENDED', 'MUST', 'MUST'],
    14: ['ECDSA P-384 with SHA-384', 'MAY', 'RECOMMENDED', 'MAY', 'RECOMMENDED'],
    15: ['Ed25519', 'RECOMMENDED', 'RECOMMENDED', 'RECOMMENDED', 'RECOMMENDED'],
    16: ['Ed448', 'MAY', 'RECOMMENDED', 'MAY', 'RECOMMENDED'],
    17: ['SM2 with SM3', 'MAY', 'MAY', 'MAY', 'MAY'],
    23: ['GOST R 34.10-2012', 'MAY', 'MAY', 'MAY', 'MAY']
};

const DNSSEC_DIGESTS = {
    1: ['SHA-1', 'MUST NOT', 'RECOMMENDED', 'MUST NOT', 'MUST'],
    2: ['SHA-256', 'RECOMMENDED', 'RECOMMENDED', 'MUST', 'MUST'],
    3: ['GOST R 34.11-94', 'MUST NOT', 'MAY', 'MUST NOT', 'MAY'],
    4: ['SHA-384', 'MAY', 'RECOMMENDED', 'MAY', 'RECOMMENDED'],
    5: ['GOST R 34.11-2012', 'MAY', 'MAY', 'MAY', 'MAY']
};

const formatRegistryValue = (value, registry, statusNames) => {
    if (!Object.hasOwn(registry, value)) return String(value);
    const entry = registry[value];

    const [name, ...statuses] = entry;
    if (statuses.every(status => status === null)) {
        return `${value} (${name}; no DNSSEC zone-signing recommendation)`;
    }
    const status = statusNames.map((label, index) => `${label}=${statuses[index]}`).join(', ');
    return `${value} (${name}; ${status})`;
};

const formatDnssecAlgorithm = (value) => formatRegistryValue(value, DNSSEC_ALGORITHMS, [
    'signing', 'validation', 'implement signing', 'implement validation'
]);

const formatDnssecDigest = (value) => formatRegistryValue(value, DNSSEC_DIGESTS, [
    'delegation', 'validation', 'implement delegation', 'implement validation'
]);

module.exports = { formatDnssecAlgorithm, formatDnssecDigest };

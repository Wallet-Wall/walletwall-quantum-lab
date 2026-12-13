// The exhibit's claims registry: every figure the page shows, where it comes from, and what kind
// of figure it is. build.mjs checks each entry against the research file it cites before the
// page is written. Values are strings, as in the lab's artifact contract (no JSON numbers).
//
// A figure's source is either {file, pointer, form}: an RFC 6901 pointer into a sealed evidence
// artifact, formatted by `form` (exact | fixed:N | int | percent:N | round | sig:N), or
// {file, line, quote}: an exact quote on one line (or a range "a-b" of wrapped lines joined by
// spaces) that contains the displayed value.

const meta = {
  repository: 'Wallet-Wall/walletwall-quantum-lab',
  commit: '0ddd37e30bbe609eda1f59e5ac3a36816166e247',
  note: 'Public main after walletwall-quantum-lab#15 (pull requests #1 to #15 merged).'
};

const classes = [
  { id: 'measured', word: 'measured', meaning: 'Measured by the lab: on a local simulated EVM, on one host, or by running test batteries. It describes that setup, not a deployed system.' },
  { id: 'simulated', word: 'simulated', meaning: 'A classical computer simulating small quantum circuits: the lab\'s sealed Qiskit Aer runs, or exact arithmetic in your browser. Not quantum hardware.' },
  { id: 'published', word: 'published', meaning: 'Taken as published from a standard, a draft standard or a paper: normative tables, published estimates, algorithmic upper bounds.' },
  { id: 'derived', word: 'derived', meaning: 'Arithmetic by the lab on published or measured figures. It is as good as its inputs.' },
  { id: 'conditional', word: 'conditional', meaning: 'Holds only under stated assumptions: a resource model\'s output, a depth limit, or a rule change that is proposed or scheduled but not in force.' },
  { id: 'unresolved', word: 'open', meaning: 'An unresolved research question. No figure is claimed.' }
];

const fonts = [
  { family: 'Sora', file: 'sora-latin-wght.woff2.b64', weight: '100 800', sha512: '5b62778ffd0054b895ddb493ff46f760f96d0dcbc6e171466ea5497c02ce02c7a12238ebde1e73c7e95530634a0eab7fe1c4f1ca9d24f6f54cf6a9e9d9bab9f2' },
  { family: 'Manrope', file: 'manrope-latin-wght.woff2.b64', weight: '200 800', sha512: '5537c005cd8f321f26fe67f6292b3ec14e88ff4b2365311628dbbe4753e01e568f6881b9f2e7d71e8e6b2c261ed25f372829dd28f89f865ce574b4e1fec29614' },
  { family: 'IBM Plex Mono', file: 'ibm-plex-mono-latin-400.woff2.b64', weight: '400', sha512: 'd5b9ed102916ebc2e1ddfe322a5dee1302329de23c0c7895639106766a52906b8ec2b9bf3ac7884dbdce6166e27d315808128d35d9609e45841e3c8c2818031a' },
  { family: 'IBM Plex Mono', file: 'ibm-plex-mono-latin-500.woff2.b64', weight: '500 600', sha512: '8e5f116c757f033e001d1622798ef0e689d860b6e4102c6d760398ebe653c6ec257bdcee0d8ec1ca7cf5663269ae36b79f8d44b5a0a81298c816ac5ed9a020ed' }
];

const packages = [
  { dir: 'evidence/ql-foundation-01', research: 'QL-01, QL-02, QL-03', title: 'Quantum simulation, resource model and signature benchmarks (sealed foundation)', record: 'research/interpretations/ql-foundation-01-r1.md', pr: 'foundation' },
  { dir: 'evidence/ql-foundation-01-r1', research: 'QL-02 model 0.2', title: 'Corrections package: the guarded code-distance rule', record: 'research/interpretations/ql-foundation-01-r2.md', pr: 'foundation' }
];

const figures = [];
const quotes = [];
const datasets = [];
const dynamic = [];
const tables = [];

// ---------------------------------------------------------------- QL-01 (sealed foundation)
const Q1 = 'evidence/ql-foundation-01/ql01/ql01-entanglement-grover.json';
const sim = (id, pointer, form, display, meaning, extra = {}) =>
  figures.push({ id, display, class: 'simulated', labLabel: extra.labLabel || 'synthetic-noise simulation (Qiskit Aer)', meaning, caveat: extra.caveat || 'A classical simulation with a synthetic noise model; not a measurement of any quantum device.', unit: extra.unit || '', source: { file: Q1, pointer, form } });

sim('ql01-interval', '/results/grover/0/ideal/interval', 'exact', 'Clopper-Pearson exact, 95%', 'How the uncertainty of each sampled success rate is stated.', { labLabel: 'method' });
sim('ql01-shots', '/inputs/shots', 'exact', '8192', 'Shots (samples) per circuit in the lab\'s runs.', { labLabel: 'input', unit: 'shots' });
sim('ql01-p1', '/inputs/noise/oneQubitDepolarizing', 'percent:1', '0.1%', 'Depolarizing error on each single-qubit gate in the synthetic noise model.', { labLabel: 'input (chosen, not a device property)' });
sim('ql01-p2', '/inputs/noise/twoQubitDepolarizing', 'percent:0', '1%', 'Depolarizing error on each two-qubit (CX) gate in the synthetic noise model.', { labLabel: 'input (chosen, not a device property)' });
sim('ql01-ro', '/inputs/noise/readoutFlip', 'percent:0', '2%', 'Probability that a measured bit is read flipped in the synthetic noise model.', { labLabel: 'input (chosen, not a device property)' });

const G = [
  { n: '2', i: '0', c: '5', exact: '1.0000', ideal: '1.0000', ilo: '0.9995', ihi: '1.0000', noisy: '0.9448', nlo: '0.9397', nhi: '0.9497', classical: '0.25', cx: '2', k: '1', marked: '11' },
  { n: '3', i: '1', c: '6', exact: '0.9453', ideal: '0.9436', ilo: '0.9384', ihi: '0.9485', noisy: '0.7375', nlo: '0.7279', nhi: '0.7471', classical: '0.25', cx: '24', k: '2', marked: '101' },
  { n: '4', i: '2', c: '7', exact: '0.9613', ideal: '0.9617', ilo: '0.9573', ihi: '0.9657', noisy: '0.4607', nlo: '0.4499', nhi: '0.4716', classical: '0.1875', cx: '84', k: '3', marked: '0110' }
];
for (const g of G) {
  const p = `/results/grover/${g.i}`;
  const id = `ql01-g${g.n}`;
  sim(`${id}-k`, `${p}/iterations`, 'exact', g.k, `Grover iterations the lab ran on ${g.n} qubits: floor(pi/4 sqrt N).`, { labLabel: 'input' });
  sim(`${id}-marked`, `${p}/marked`, 'exact', g.marked, `The marked item in the lab's ${g.n}-qubit run (Qiskit bit order).`, { labLabel: 'input' });
  sim(`${id}-exact`, `${p}/exactStatevectorSuccess`, 'fixed:4', g.exact, `Exact (statevector) probability of reading the marked item after ${g.k} iteration(s) on ${g.n} qubits.`, { labLabel: 'exact (statevector)', caveat: 'Exact arithmetic on a classical computer; it checks the circuit, not any device.' });
  sim(`${id}-ideal`, `${p}/ideal/estimate`, 'fixed:4', g.ideal, `Sampled success rate, noiseless simulator, ${g.n} qubits.`, { labLabel: 'ideal simulation (sampled)', caveat: 'Finite-shot estimate from a noiseless classical simulator.' });
  sim(`${id}-ideal-lo`, `${p}/ideal/ci95Low`, 'fixed:4', g.ilo, `Lower end of the exact 95% Clopper-Pearson interval, noiseless, ${g.n} qubits.`, { labLabel: 'ideal simulation (interval)' });
  sim(`${id}-ideal-hi`, `${p}/ideal/ci95High`, 'fixed:4', g.ihi, `Upper end of the exact 95% Clopper-Pearson interval, noiseless, ${g.n} qubits.`, { labLabel: 'ideal simulation (interval)' });
  sim(`${id}-noisy`, `${p}/noisy/estimate`, 'fixed:4', g.noisy, `Sampled success rate under the synthetic noise model, ${g.n} qubits.`);
  sim(`${id}-noisy-lo`, `${p}/noisy/ci95Low`, 'fixed:4', g.nlo, `Lower end of the 95% interval under synthetic noise, ${g.n} qubits.`);
  sim(`${id}-noisy-hi`, `${p}/noisy/ci95High`, 'fixed:4', g.nhi, `Upper end of the 95% interval under synthetic noise, ${g.n} qubits.`);
  sim(`${id}-classical`, `${p}/classicalRandomQueriesSuccess`, 'exact', g.classical, `Chance that ${g.k} distinct random classical guesses find the item among ${2 ** Number(g.n)}.`, { labLabel: 'reference (k/N at this N only)', caveat: 'Success of k random classical queries at this N only; not an asymptotic claim.' });
  sim(`${id}-cx`, `/results/circuits/${g.c}/transpiled/ops/cx`, 'exact', g.cx, `Two-qubit (CX) gates after transpilation, ${g.n}-qubit Grover circuit.`, { labLabel: 'circuit count' });
  dynamic.push(`${id}-k`, `${id}-marked`);
}

sim('ql01-chsh-exact', '/results/chsh/exactS', 'fixed:4', '2.8284', 'Exact CHSH value S for the lab\'s four measurement settings (2 sqrt 2).', { labLabel: 'exact (statevector)', caveat: 'Exact arithmetic; it checks the simulator and circuits against quantum predictions.' });
sim('ql01-chsh-ideal', '/results/chsh/ideal/S', 'fixed:4', '2.8391', 'CHSH S estimated from sampled counts, noiseless simulator.', { labLabel: 'ideal simulation (sampled)', caveat: 'A finite-shot estimate; its 95% interval contains 2 sqrt 2, so it does not exceed the quantum bound.' });
sim('ql01-chsh-ideal-se', '/results/chsh/ideal/standardError', 'fixed:4', '0.0156', 'Standard error of the noiseless CHSH estimate.', { labLabel: 'ideal simulation (uncertainty)' });
sim('ql01-chsh-ideal-lo', '/results/chsh/ideal/ci95Low', 'fixed:4', '2.8086', 'Lower end of the 95% interval of the noiseless CHSH estimate.', { labLabel: 'ideal simulation (interval)' });
sim('ql01-chsh-ideal-hi', '/results/chsh/ideal/ci95High', 'fixed:4', '2.8696', 'Upper end of the 95% interval of the noiseless CHSH estimate.', { labLabel: 'ideal simulation (interval)' });
sim('ql01-chsh-noisy', '/results/chsh/noisy/S', 'fixed:4', '2.5535', 'CHSH S under the synthetic noise model.');
sim('ql01-chsh-noisy-se', '/results/chsh/noisy/standardError', 'fixed:4', '0.0170', 'Standard error of the CHSH estimate under synthetic noise.');
sim('ql01-chsh-classical', '/results/chsh/classicalBound', 'exact', '2', 'The largest S any local classical model can give (the CHSH bound).', { labLabel: 'bound', caveat: 'A mathematical bound, stated by the lab beside its results.' });
sim('ql01-bell-noisy', '/results/bell/noisy/estimate', 'fixed:4', '0.9502', 'Bell pair: share of shots reading 00 or 11 under synthetic noise (exactly 1 without noise).');
figures.push({ id: 'ql01-chsh-sigma', display: '32', unit: 'standard errors', class: 'derived', labLabel: 'interpretation R1', meaning: 'How far the synthetic-noise CHSH value stays above the classical bound, in standard errors.', caveat: 'The lab\'s arithmetic on its simulated estimate; it says nothing about hardware.', source: { file: 'research/interpretations/ql-foundation-01-r1.md', line: '50', quote: 'stays above the classical bound 2 by about 32 standard errors.' } });

datasets.push(
  { id: 'ql01-circuits', class: 'simulated', labLabel: 'raw counts and circuit sizes', meaning: 'Every QL-01 circuit: logical and transpiled sizes, ideal and synthetic-noise counts of 8192 shots.', file: Q1, pointer: '/results/circuits' },
  { id: 'ql01-limitations', class: 'simulated', labLabel: 'limitations', meaning: 'The limitations the QL-01 artifact states.', file: Q1, pointer: '/limitations' },
  { id: 'ql01-nonclaims', class: 'simulated', labLabel: 'non-claims', meaning: 'What the QL-01 artifact explicitly does not claim.', file: Q1, pointer: '/nonClaims' }
);

// ---------------------------------------------------------------- QL-02 model 0.2 (corrections package)
const Q2 = 'evidence/ql-foundation-01-r1/ql02/ql02-surface-code-ecdlp-256.v0.2.json';
figures.push(
  { id: 'ql02-bits', display: '256', unit: 'bits', class: 'published', labLabel: 'input (curve size)', meaning: 'Size of the prime field of the elliptic curve in the QL-02 scenario.', caveat: 'Not specific to secp256k1 or to any deployed key.', source: { file: Q2, pointer: '/inputs/logicalEstimate/curveBits', form: 'exact' } },
  { id: 'ql02-logical-qubits', display: '2,330', unit: 'logical qubits', class: 'published', labLabel: 'ALGORITHMIC_UPPER_BOUND', meaning: 'At most this many logical qubits for Shor\'s algorithm on a curve over a 256-bit prime field (Roetteler, Naehrig, Svore, Lauter 2017).', caveat: 'An upper bound for the 2017 circuits; later constructions report lower logical costs.', source: { file: Q2, pointer: '/results/logicalEstimate/logicalQubits', form: 'int' } },
  { id: 'ql02-toffoli', display: '128,748,355,584', unit: 'Toffoli gates', class: 'published', labLabel: 'ALGORITHMIC_UPPER_BOUND', meaning: 'At most this many Toffoli gates for the same circuits.', caveat: 'An upper bound for the 2017 circuits.', source: { file: Q2, pointer: '/results/logicalEstimate/toffoliCount', form: 'int' } },
  { id: 'ql02-patches', display: '4,798', unit: 'surface-code patches', class: 'conditional', labLabel: 'CONDITIONAL_MODEL_OUTPUT', meaning: 'Logical patches in the model\'s layout: 2Q + ceil(sqrt(8Q)) + 1 for Q = 2,330.', caveat: 'A layout formula of the model; routing beyond it is omitted.', source: { file: Q2, pointer: '/results/rows/0/layoutLogicalQubits', form: 'int' } }
);
datasets.push(
  { id: 'ql02-rows', class: 'conditional', labLabel: 'CONDITIONAL_MODEL_OUTPUT', meaning: 'All 18 rows of the surface-code model 0.2: code distance, physical qubits (algorithm patches only), logical cycle and model runtime for each assumed error rate, error budget and crossing prefactor.', file: Q2, pointer: '/results/rows' },
  { id: 'ql02-kinds', class: 'conditional', labLabel: 'quantity kinds', meaning: 'How the QL-02 artifact labels each kind of quantity.', file: Q2, pointer: '/results/quantityKinds' },
  { id: 'ql02-presets', class: 'conditional', labLabel: 'inputs', meaning: 'The assumed physical-qubit parameter sets (hypothetical devices).', file: Q2, pointer: '/inputs/physicalQubits' },
  { id: 'ql02-nonclaims', class: 'conditional', labLabel: 'non-claims', meaning: 'What the QL-02 artifact explicitly does not claim.', file: Q2, pointer: '/nonClaims' }
);

const R1 = 'research/interpretations/ql-foundation-01-r1.md';
quotes.push(
  { id: 'r1-rates', file: R1, line: '31', quote: 'These rates are chosen inputs, not properties of any device.' },
  { id: 'r1-nohw', file: R1, line: '50-51', quote: 'None of this describes hardware, and none of it may be extrapolated to cryptographic search.' },
  { id: 'r1-secp', file: R1, line: '57', quote: 'nothing here is specific to secp256k1 or to any deployed key.' },
  { id: 'r1-presets', file: R1, line: '76', quote: 'These are estimator presets, not measurements of any device.' },
  { id: 'r1-neither', file: R1, line: '81-82', quote: 'The rows are therefore neither upper nor lower bounds on the cost of any real attack.' },
  { id: 'r1-later', file: R1, line: '94-96', quote: 'later constructions report far lower logical costs (for example Haener et al. 2020; Litinski 2023), and other codes, architectures and hardware give different values.' },
  { id: 'r1-when', file: R1, line: '96-97', quote: 'It is not a prediction of when, or whether, any key can be computed.' },
  { id: 'r1-patch', file: R1, line: '68', quote: '2 d^2 physical qubits per logical patch' },
  { id: 'ql01-settings', file: 'python/walletwall_quantum/ql01.py', line: '35', quote: '("chsh-a0-b0", 0.0, math.pi / 4),' }
);


// ---------------------------------------------------------------- QL-04 security margins 01
packages.push({ dir: 'evidence/security-margins-01', research: 'QL-04', title: 'Security margins 01: generic attack costs, category references and weakest-link composition', record: 'research/SECURITY-MARGINS-01.md', results: 'research/security-margins-01-results.md', pr: 'walletwall-quantum-lab#8' });
const Q4 = 'evidence/security-margins-01/ql04/ql04-security-margins-01.json';
const SM = 'research/SECURITY-MARGINS-01.md';
for (const [i, cat] of [['0', '1'], ['2', '3'], ['4', '5']]) {
  const b = `/results/categoryReferences/categories/${i}`;
  const pub = (id, ptr, display, meaning) => figures.push({ id, display, class: 'published', labLabel: 'GUIDANCE', meaning, caveat: 'NIST guidance as restated by the lab; a reference figure, not an estimate of any attack on a real system.', source: { file: Q4, pointer: ptr, form: 'exact' } });
  const ref = { '1': ['key search on a block cipher with a 128-bit key (AES-128)', '143', ['130', '106', '74']], '3': ['key search on a block cipher with a 192-bit key (AES-192)', '207', ['193', '169', '137']], '5': ['key search on a block cipher with a 256-bit key (AES-256)', '272', ['258', '234', '202']] }[cat];
  pub(`ql04-cat${cat}`, `${b}/category`, cat, `NIST security category ${cat}.`);
  pub(`ql04-cat${cat}-attack`, `${b}/referenceAttack`, ref[0], `The reference attack that anchors category ${cat}.`);
  pub(`ql04-cat${cat}-classical`, `${b}/classicalGatesLog2`, ref[1], `log2 of the classical gates of category ${cat}'s reference attack.`);
  ['40', '64', '96'].forEach((d, j) => pub(`ql04-cat${cat}-q${d}`, `${b}/quantumGatesLog2AtMaxDepth/${j}/quantumGatesLog2`, ref[2][j], `log2 of the quantum gates of category ${cat}'s reference attack when circuit depth is limited to 2^${d}.`));
}
figures.push(
  { id: 'ql04-grover-iters', display: '127.6515', unit: 'log2 iterations', class: 'derived', labLabel: 'DERIVED', meaning: 'Grover iterations, in the query model, to find one preimage of a 256-bit hash: about (pi/4) 2^128.', caveat: 'A query count: it omits the circuit, error correction and the loss of speed-up when the work is split across machines.', source: { file: Q4, pointer: '/results/publishedSearchCircuits/rows/0/derived/queryModelIterationsLog2', form: 'exact' } },
  { id: 'ql04-sha256-bits', display: '256', unit: 'bits', class: 'published', labLabel: 'input (output size of SHA-256)', meaning: 'Output size of the hash function in the published search estimate.', caveat: 'SHA-256, as in the published estimate.', source: { file: Q4, pointer: '/results/publishedSearchCircuits/rows/0/outputBits', form: 'exact' } },
  { id: 'ql04-sha256-depth', display: '153.8', unit: 'log2 surface-code cycles', class: 'published', labLabel: 'PUBLISHED_ESTIMATE', meaning: 'Depth of one published fault-tolerant estimate of Grover search on SHA-256, in surface-code cycles.', caveat: 'One published estimate, quoted for scale; not verified by the lab for the functions WalletWall uses.', source: { file: Q4, pointer: '/results/publishedSearchCircuits/rows/0/published/depthSurfaceCodeCyclesLog2', form: 'exact' } },
  { id: 'ql04-cycles-per-iter', display: '26.1', unit: 'log2 cycles per iteration', class: 'derived', labLabel: 'DERIVED', meaning: 'Published depth minus the iteration count: the surface-code cycles one Grover iteration costs in that estimate.', caveat: 'Approximate, as both inputs are.', source: { file: Q4, pointer: '/results/publishedSearchCircuits/rows/0/derived/cyclesPerIterationLog2', form: 'exact' } },
  { id: 'ql04-gap-lo', display: '9.7', unit: 'bits', class: 'derived', labLabel: 'Published estimate, Derived', meaning: 'Smallest distance between a published ML-DSA lattice estimate and NIST\'s reference figure for its category.', caveat: 'Where the designers state an uncertainty, it is larger than this gap.', source: { file: SM, line: '177', quote: 'Published estimates lie 9.7 to 13.4 bits above NIST\'s reference figures' } },
  { id: 'ql04-gap-hi', display: '13.4', unit: 'bits', class: 'derived', labLabel: 'Published estimate, Derived', meaning: 'Largest distance between a published ML-DSA lattice estimate and NIST\'s reference figure for its category.', caveat: 'Where the designers state an uncertainty, it is larger than this gap.', source: { file: SM, line: '177', quote: 'Published estimates lie 9.7 to 13.4 bits above NIST\'s reference figures' } }
);
datasets.push(
  { id: 'ql04-profiles', class: 'conditional', labLabel: 'CONDITIONAL_MODEL_OUTPUT', meaning: 'The eight authorization profiles QL-04 evaluated: their goals, components, floors and binding components.', file: Q4, pointer: '/results/profiles' },
  { id: 'ql04-categories', class: 'published', labLabel: 'GUIDANCE', meaning: 'NIST category reference figures as the lab restates them.', file: Q4, pointer: '/results/categoryReferences' },
  { id: 'ql04-unresolved', class: 'unresolved', labLabel: 'UNRESOLVED', meaning: 'The questions QL-04 leaves open.', file: Q4, pointer: '/results/unresolved' }
);
quotes.push(
  { id: 'm-settings', file: SM, line: '119-120', quote: '*chosen-content*, where an attacker can influence what the signer signs, so a digest computed before signing must resist collisions; and *fixed-content*, where it cannot, so only second preimages matter.' },
  { id: 'm-42', file: SM, line: '152', quote: 'A quantum query count is far from a cost' },
  { id: 'm-45', file: SM, line: '228', quote: 'A digest signed in place of a message caps the profile at the digest' },
  { id: 'm-47', file: SM, line: '284', quote: 'Two signatures: the floor is the stronger, the hedge depends on the foundations' },
  { id: 'm-48', file: SM, line: '303', quote: 'Accepted alternatives set the floor at the weakest' }
);


// ---------------------------------------------------------------- authorization message format 1 (proposed) and verifier economics 01
packages.push(
  { dir: 'evidence/authorization-01', research: 'AUTHORIZATION-01', title: 'Authorization message format 1 (proposed): three reference serializers', record: 'research/AUTHORIZATION-01.md', results: 'research/authorization-01-results.md', pr: 'walletwall-quantum-lab#6' },
  { dir: 'evidence/verifier-economics-01', research: 'VERIFIER-ECONOMICS-01', title: 'ML-DSA-65 and ML-DSA-87 EVM verification costs, measured', record: 'research/VERIFIER-ECONOMICS-01.md', results: 'research/verifier-economics-01-results.md', pr: 'walletwall-quantum-lab#7' }
);
const AM = 'research/AUTHORIZATION-MESSAGE-1.md';
figures.push(
  { id: 'am1-len', display: '371', unit: 'bytes', class: 'published', labLabel: 'proposed format (research profile, not adopted)', meaning: 'Length of every authorization message in the proposed format 1.', caveat: 'A research proposal of the lab; not adopted and not used by any Vault.', source: { file: AM, line: '24', quote: 'Every message is exactly 371 bytes' } },
  { id: 'am1-header', display: '170', unit: 'bytes', class: 'published', labLabel: 'proposed format (research profile, not adopted)', meaning: 'Header length of the proposed message.', caveat: 'A research proposal; not adopted.', source: { file: AM, line: '24', quote: 'a 170-byte header and a 201-byte body' } },
  { id: 'am1-body', display: '201', unit: 'bytes', class: 'published', labLabel: 'proposed format (research profile, not adopted)', meaning: 'Body length of the proposed message.', caveat: 'A research proposal; not adopted.', source: { file: AM, line: '24', quote: 'a 170-byte header and a 201-byte body' } }
);
quotes.push({ id: 'am1-cite', file: AM, line: '24', quote: 'Every message is exactly 371 bytes' });
tables.push({ id: 'am1-layout', class: 'published', labLabel: 'proposed format (research profile, not adopted)', meaning: 'Field layout of authorization message format 1: the header and the TRANSFER body (offset, width, field, type, rule).', file: AM, lines: ['93', '94', '95', '96', '97', '98', '99', '100', '101', '102', '121', '122', '123', '124', '125'] });

const Q3 = 'evidence/ql-foundation-01/ql03/ml-dsa-65.summary.json';
const Q3s = 'evidence/ql-foundation-01/ql03/slh-dsa-sha2-192s.summary.json';
const size = (id, file, ptr, display, meaning) => figures.push({ id, display, unit: 'bytes', class: 'measured', labLabel: 'measured, matches the FIPS table', meaning, caveat: 'Encoding sizes measured by QL-03 and equal to the standard\'s table.', source: { file, pointer: ptr, form: 'int' } });
size('ql03-mldsa65-pk', Q3, '/results/sizes/publicKey/measuredBytes', '1,952', 'ML-DSA-65 public key, as FIPS 204 encodes it.');
size('ql03-mldsa65-sig', Q3, '/results/sizes/signature/measuredBytes', '3,309', 'ML-DSA-65 signature.');
size('ql03-slh192s-pk', Q3s, '/results/sizes/publicKey/measuredBytes', '48', 'SLH-DSA-SHA2-192s public key.');
size('ql03-slh192s-sig', Q3s, '/results/sizes/signature/measuredBytes', '16,224', 'SLH-DSA-SHA2-192s signature.');

const V = 'evidence/verifier-economics-01/records/verification.json';
const VR = 'research/verifier-economics-01-results.md';
const BUILDS = [['65-code', 'zknox-65-code@0.8.30', 'ML-DSA-65, key stored in contract code'], ['65-calldata', 'zknox-65-calldata@0.8.30', 'ML-DSA-65, expanded key sent in calldata'], ['87-calldata', 'zknox-87-calldata@0.8.30', 'ML-DSA-87, expanded key sent in calldata']];
const VEX = { '65-code': ['1,668,027', '9', '4,100'], '65-calldata': ['1,321,497', '8', '42,148'], '87-calldata': ['1,753,658', '6', '73,028'] };
for (const [k, b, label] of BUILDS) {
  const m = (id, ptr, form, display, meaning, extra = {}) => figures.push({ id, display, unit: extra.unit || '', class: 'measured', labLabel: 'MEASURED (local simulated EVM)', meaning, caveat: 'Measured on a local simulated EVM (Hardhat 3.14.0, EDR, hardfork osaka, solc 0.8.30); nothing deployed, no public network.', source: { file: V, pointer: `/results/${b}${ptr}`, form } });
  m(`ve01-${k}-mean`, '/am1Stats/mean', 'int', VEX[k][0], `${label}: gas of one verification inside the call, mean over the 11 message cases.`, { unit: 'gas' });
  m(`ve01-${k}-k`, '/batchAtCap/accepted', 'exact', VEX[k][1], `${label}: most verifications one transaction completed under the per-transaction gas cap.`, { unit: 'verifications' });
  dynamic.push(`ve01-${k}-mean`, `ve01-${k}-k`);
  m(`ve01-${k}-cd`, '/directTxStats/calldataBytes/mean', 'int', VEX[k][2], `${label}: calldata bytes of one direct verification transaction.`, { unit: 'bytes' });
  datasets.push({ id: `ve01-${k}`, class: 'measured', labLabel: 'MEASURED (local simulated EVM)', meaning: `${label}: every measured figure of this build (per-message gas, batches up to the cap, direct transactions, key setting).`, file: V, pointer: `/results/${b}` });
}
figures.push(
  { id: 've01-cap', display: '16,777,216', unit: 'gas', class: 'published', labLabel: 'EIP-7825 per-transaction cap, as configured and observed', meaning: 'Most gas one transaction may use under EIP-7825; the simulated node refused 16,777,217.', caveat: 'A protocol rule as configured in the simulated node.', source: { file: VR, line: '178', quote: 'Largest k under the 16,777,216 cap (MEASURED)' } },
  { id: 've01-block', display: '60,000,000', unit: 'gas', class: 'published', labLabel: 'environment (block gas limit read on chain)', meaning: 'Block gas limit of the simulated chain, set to the Ethereum mainnet value the lab read.', caveat: 'A network parameter that changes over time.', source: { file: VR, line: '14', quote: 'block gas limit 60,000,000' } },
  { id: 've01-blob-65', display: '38,112', unit: 'bytes', class: 'measured', labLabel: 'MEASURED', meaning: 'Expanded ML-DSA-65 key data the calldata verifier reads with every call.', caveat: 'Precomputed key data, about 20 times the FIPS 204 public key.', source: { file: V, pointer: '/results/zknox-65-calldata@0.8.30/setKey/0/blobBytes', form: 'int' } },
  { id: 've01-blob-87', display: '67,680', unit: 'bytes', class: 'measured', labLabel: 'MEASURED', meaning: 'Expanded ML-DSA-87 key data the calldata verifier reads with every call.', caveat: 'Precomputed key data.', source: { file: V, pointer: '/results/zknox-87-calldata@0.8.30/setKey/0/blobBytes', form: 'int' } },
  { id: 've01-7976-65', display: '+44.4%', unit: '', class: 'conditional', labLabel: 'ESTIMATE / HYPOTHETICAL', meaning: 'Estimated change in gas for an ML-DSA-65 calldata-key verification if EIP-7976 (a calldata floor of 64 gas per byte) takes effect.', caveat: 'Scheduled for Glamsterdam, which has no mainnet date; other scheduled changes are not modelled.', source: { file: VR, line: '226', quote: '| zknox-65-calldata | 1,882,173 | 42,148 | 2,718,472 | 2,718,472 | +44.4% |' } },
  { id: 've01-7976-87', display: '+73.2%', unit: '', class: 'conditional', labLabel: 'ESTIMATE / HYPOTHETICAL', meaning: 'The same estimate for ML-DSA-87 with its key in calldata.', caveat: 'Scheduled for Glamsterdam, which has no mainnet date.', source: { file: VR, line: '227', quote: '| zknox-87-calldata | 2,710,502 | 73,028 | 4,694,792 | 4,694,792 | +73.2% |' } },
  { id: 've01-8037-setkey', display: '62,649,293', unit: 'gas', class: 'conditional', labLabel: 'ESTIMATE / HYPOTHETICAL', meaning: 'Estimated gas to store the ML-DSA-65 key in contract code under EIP-8037 (1,530 gas per new state byte), against 8,710,261 measured today.', caveat: 'Would exceed today\'s block gas limit of 60,000,000; scheduled, not in force.', source: { file: VR, line: '231', quote: '| setKey of the stored ML-DSA-65 key (2 contracts of 20,161 bytes) | 8,710,261 | 62,649,293 |' } },
  { id: 've01-setkey-now', display: '8,710,261', unit: 'gas', class: 'measured', labLabel: 'MEASURED', meaning: 'Measured gas to store the expanded ML-DSA-65 key in two contracts of code.', caveat: 'Measured on a local simulated EVM.', source: { file: VR, line: '231', quote: '| setKey of the stored ML-DSA-65 key (2 contracts of 20,161 bytes) | 8,710,261 | 62,649,293 |' } }
);


// ---------------------------------------------------------------- the other sealed packages (listed in the ledger)
packages.push(
  { dir: 'evidence/crypto-validation-01', research: 'CRYPTO-VALIDATION-01', title: 'ML-DSA and SLH-DSA across six implementations', record: 'research/CRYPTO-VALIDATION-01.md', results: 'research/crypto-validation-01-results.md', pr: 'walletwall-quantum-lab#2' },
  { dir: 'evidence/key-admission-01-conformance', research: 'KEY-ADMISSION-01', title: 'ML-DSA public-key conformance validation', record: 'research/KEY-ADMISSION-01.md', results: 'research/key-admission-01-results.md', pr: 'walletwall-quantum-lab#5' },
  { dir: 'evidence/crypto-resilience-01', research: 'CRYPTO-RESILIENCE-01 (R-18)', title: 'Wycheproof and Crucible batteries on the six ML-DSA implementations, with defect-class controls', record: 'research/CRYPTO-RESILIENCE-01.md', results: 'research/crypto-resilience-01-results.md', pr: 'walletwall-quantum-lab#9' },
  { dir: 'evidence/diverse-authorization-01', research: 'DIVERSE-AUTHORIZATION-01 (R-19)', title: 'ML-DSA with SLH-DSA under published constructions; SLH-DSA verification on a simulated EVM', record: 'research/DIVERSE-AUTHORIZATION-01.md', results: 'research/diverse-authorization-01-results.md', pr: 'walletwall-quantum-lab#10' },
  { dir: 'evidence/hash-based-feasibility-01', research: 'HASH-BASED-FEASIBILITY-01 (R-23, R-24)', title: 'Category 3 and 5 hash-based verification in the EVM, the SP 800-230 draft and SHA-512 economics', record: 'research/HASH-BASED-FEASIBILITY-01.md', results: 'research/hash-based-feasibility-01-results.md', pr: 'walletwall-quantum-lab#12' },
  { dir: 'evidence/stateful-hash-feasibility-01', research: 'STATEFUL-HASH-FEASIBILITY-01 (R-26)', title: 'LMS, HSS, XMSS and XMSS^MT as an authorization or recovery credential', record: 'research/STATEFUL-HASH-FEASIBILITY-01.md', results: 'research/stateful-hash-feasibility-01-results.md', pr: 'walletwall-quantum-lab#13' },
  { dir: 'evidence/stateful-hash-conformance-01', research: 'STATEFUL-HASH-CONFORMANCE-01 (R-28)', title: 'The pinned LMS and HSS verifier against the RFC 8554 and RFC 9858 known answers', record: 'research/STATEFUL-HASH-CONFORMANCE-01.md', results: 'research/stateful-hash-conformance-01-results.md', pr: 'walletwall-quantum-lab#14' },
  { dir: 'evidence/evm-mldsa-conformance-01', research: 'EVM-MLDSA-CONFORMANCE-01 (R-29)', title: 'Two published on-chain ML-DSA verifiers against the NIST ACVP and Wycheproof cases', record: 'research/EVM-MLDSA-CONFORMANCE-01.md', results: 'research/evm-mldsa-conformance-01-results.md', pr: 'walletwall-quantum-lab#15' }
);
const EV = 'docs/EVIDENCE.md';
quotes.push(
  { id: 'ev-match', file: EV, line: '62-63', quote: 'A matching digest establishes **integrity relative to a trusted commitment**: the bytes equal the bytes that were committed to.' },
  { id: 'ev-not', file: EV, line: '65-68', quote: '- authenticity (who produced the bytes): nothing is signed; - freshness (that this is the latest version); - scientific correctness of the content; - completeness beyond the files the manifest declares.' },
  { id: 'ev-trusted', file: EV, line: '70-71', quote: 'The manifest identity must be obtained from a trusted channel (for example the owner\'s review record) for the check to mean anything' }
);


// ---------------------------------------------------------------- agreement: EVM ML-DSA conformance 01 (R-29) and crypto resilience 01 (R-18)
const EMCR = 'research/evm-mldsa-conformance-01-results.md';
const EMC = 'research/EVM-MLDSA-CONFORMANCE-01.md';
const CRR = 'research/crypto-resilience-01-results.md';
tables.push(
  { id: 'emc-outcomes', class: 'measured', labLabel: 'Measured (local simulated EVM; off-chain libraries as run or as sealed)', meaning: 'Every verifier\'s answers on the NIST ACVP and Wycheproof ML-DSA-65 and ML-DSA-87 verification cases.', file: EMCR, header: true, lines: ['39', '41', '42', '43', '44', '45', '46', '47', '48', '49', '50', '51', '52', '53', '54', '55'], package: 'evidence/evm-mldsa-conformance-01' },
  { id: 'cr01-controls', class: 'measured', labLabel: 'Measured (deliberately defective copies of one implementation)', meaning: 'Seven deliberately defective controls and which external battery noticed each defect.', file: CRR, header: true, lines: ['191', '193', '194', '195', '196', '197', '198', '199'], package: 'evidence/crypto-resilience-01' }
);
figures.push(
  { id: 'emc-cases', display: '481', unit: 'cases', class: 'measured', labLabel: 'Measured', meaning: 'Standard verification cases executed through every verifier in EVM ML-DSA conformance 01.', caveat: 'A further 150 cases were not executed, each with its recorded reason; ML-DSA-44 and the internal interface were out of scope.', source: { file: EMCR, line: '57', quote: 'Every one of the 481 executable cases got the same answer (accept or not) from every verifier that answered it; split cases: 0.' } },
  { id: 'emc-split', display: '0', unit: 'cases', class: 'measured', labLabel: 'Measured', meaning: 'Cases on which the verifiers that answered disagreed.', caveat: 'Agreement on these cases; not a proof of correctness.', valueInQuote: 'split cases: 0', source: { file: EMCR, line: '57', quote: 'Every one of the 481 executable cases got the same answer (accept or not) from every verifier that answered it; split cases: 0.' } },
  { id: 'cr01-wyche-base', display: '1555/1555', unit: 'cases', class: 'measured', labLabel: 'Measured', meaning: 'Wycheproof cases the unmodified base implementation passed before the defective controls were made from it.', caveat: 'The baseline of the control experiment.', source: { file: CRR, line: '189', quote: 'Baseline on the unmodified base: Wycheproof 1555/1555, Crucible 60/60' } },
  { id: 'cr01-cruc-base', display: '60/60', unit: 'tests', class: 'measured', labLabel: 'Measured', meaning: 'Crucible tests the unmodified base implementation passed.', caveat: 'The baseline of the control experiment.', source: { file: CRR, line: '189', quote: 'Baseline on the unmodified base: Wycheproof 1555/1555, Crucible 60/60' } }
);
quotes.push(
  { id: 'r-emc-unanimity', file: EMCR, line: '58', quote: 'SKALE\'s registered (precomputed) path and its full computation answered alike on 439 of 439 cases both answered; ZKNOX\'s code-key and calldata-key ML-DSA-65 builds on 225 of 225.' },
  { id: 'cr01-noticed', file: 'research/CRYPTO-RESILIENCE-01.md', line: '148-149', quote: 'Every control run was conclusive. Wycheproof noticed every control. Crucible, at the pinned revision, did not notice three' },
  { id: 'emc-cq', file: EMC, line: '160', quote: 'A coefficient written as c + q is accepted by both: the key data is not canonical.' },
  { id: 'emc-tr', file: EMC, line: '164-165', quote: 'The key data carries an identity (tr) that is not bound to the material that verifies.' },
  { id: 'emc-factory', file: EMC, line: '166-167', quote: 'SKALE\'s published path does not expose this: its factory serves only data it computed itself from a key whose keccak256 names the address' },
  { id: 'emc-agree', file: EMC, line: '193-194', quote: 'They agreed on every case, so on this evidence a requirement that both accept would have caught nothing a single verifier missed, at the cost of both verifications.' },
  { id: 'emc-share', file: EMC, line: '196-197', quote: 'They share everything cryptographic: the same scheme, parameter sets, hash function (SHAKE256) and hardness assumptions (Module-LWE and Module-SIS).' },
  { id: 'emc-diverse', file: EMC, line: '199', quote: 'implementation diversity of one scheme does not provide it.' }
);


// ---------------------------------------------------------------- the lab's queued research that bears on this exhibit
tables.push({ id: 'roadmap-open', class: 'unresolved', labLabel: 'roadmap item (queued, not done)', meaning: 'Research items the lab has queued that bear on the figures shown here.', file: 'docs/ROADMAP.md', header: true, lines: ['6', '13', '20', '23', '24', '32', '34', '37', '38'] });


// ---------------------------------------------------------------- wording: CHSH bound, measurement axes, conformance limits
quotes.push(
  { id: 'r1-tsirelson', file: R1, line: '41-42', quote: 'The Tsirelson bound 2 sqrt 2 limits the expectation value of S.' },
  { id: 'ql01-axes', file: 'python/walletwall_quantum/ql01.py', line: '174', quote: 'Measure cos(t) Z + sin(t) X on each qubit of |Phi+>: RY(-t), then a Z measurement.' },
  { id: 'emc-noverdict', file: EMC, line: '138-139', quote: 'SKALE\'s full computation for ML-DSA-87 through the library entry ran out of gas under the EIP-7825 cap of 16,777,216 on the long ACVP messages: 7 cases of 3,637 to 8,171 bytes.' },
  { id: 'emc-unaudited', file: EMC, line: '260', quote: 'Both verifiers are stated by their authors to be unaudited research code (S-13, S-14).' },
  { id: 'emc-status', file: EMC, line: '5', quote: 'Nothing here is a production security claim.' },
  { id: 'emc-scope', file: EMC, line: '8', quote: 'No ML-DSA-44 case and no internal-interface case (published verifiers expose both: outside this increment\'s scope)' },
  { id: 'emc-simevm', file: EMC, line: '258', quote: 'A simulated EVM (Hardhat EDR) is not a mainnet client; nothing was run on any network.' }
);
figures.push(
  { id: 'ql01-chsh-above', display: '0.0107', unit: '', class: 'derived', labLabel: 'interpretation R1', meaning: 'How far the noiseless CHSH estimate lies above 2 sqrt 2.', caveat: 'A finite-shot fluctuation: the estimate\'s 95% interval contains the bound, which limits the expected value of S.', source: { file: R1, line: '43', quote: 'it lies 0.0107 (0.69 standard errors) above 2 sqrt 2' } },
  { id: 'emc-not-run', display: '150', unit: 'cases', class: 'measured', labLabel: 'record', meaning: 'Verification cases recorded as not executed, each with its reason (for example an interface neither verifier exposes).', caveat: 'A case that was not executed has not passed.', source: { file: EMC, line: '7', quote: '481 executed, 150 recorded as not executed with the reason' } }
);

export default { meta, classes, fonts, packages, figures, quotes, datasets, tables, dynamic };

import { Actor } from 'apify';
import { checkPackageTrust, detectSlopsquatting, auditManifest, checkInstallRisk, validateToolInput } from './core.js';

// Pay-per-event: charge ONLY after a successful result has been stored.
// Input errors and any thrown failure (4xx/5xx equivalent, e.g. upstream
// registry/OSV errors) exit before this point, so Actor.charge() is
// never called for them.
// Event names must match the pricing events defined in Apify Console
// (Publication > Monetization > Pay per event).
const CHARGE_EVENTS = {
    'check-package': 'check-package',
    'check-slopsquat': 'check-slopsquat',
    'audit-manifest': 'audit-manifest',
    'check-install-risk': 'check-install-risk',
};

// Accept the MCP tool names as aliases for the hyphenated modes.
const MODE_ALIASES = {
    check_package_trust: 'check-package',
    detect_slopsquatting: 'check-slopsquat',
    audit_dependency_manifest: 'audit-manifest',
    check_install_risk: 'check-install-risk',
};

const TOOLS = {
    'check-package': { tool: 'check_package_trust', run: checkPackageTrust },
    'check-slopsquat': { tool: 'detect_slopsquatting', run: detectSlopsquatting },
    'audit-manifest': { tool: 'audit_dependency_manifest', run: auditManifest },
    'check-install-risk': { tool: 'check_install_risk', run: checkInstallRisk },
};

async function chargeOnSuccess(mode) {
    const eventName = CHARGE_EVENTS[mode];
    if (!eventName) return;
    const pricing = Actor.getChargingManager?.().getPricingInfo?.();
    if (pricing && !pricing.isPayPerEvent) {
        console.log(`Skipping charge for ${eventName}: pay-per-event pricing is not active.`);
        return;
    }
    const { eventChargeLimitReached } = await Actor.charge({ eventName, count: 1 });
    if (eventChargeLimitReached) {
        console.log(`Charge limit reached for ${eventName}.`);
    }
}

await Actor.init();

try {
    const input = (await Actor.getInput()) ?? {};
    const mode = MODE_ALIASES[input.mode] ?? input.mode ?? 'check-package';
    const entry = TOOLS[mode];
    if (!entry) {
        throw new Error(`unknown mode: ${mode} (expected check-package, check-slopsquat, audit-manifest, or check-install-risk)`);
    }

    // Validation throws on bad input before any work (and before charging).
    const validated = validateToolInput(entry.tool, input);
    const result = await entry.run(validated);

    // Store the result first, then charge: a crash before this point
    // must never bill the user.
    await Actor.pushData({ mode, ...result });
    await Actor.setValue('OUTPUT', { mode, ...result });
    await chargeOnSuccess(mode);
    console.log(`PkgShield ${mode} done.`);
} catch (error) {
    // No charge on failure: rethrow so the run is marked failed.
    console.error(`PkgShield run failed (not charged): ${error.message}`);
    throw error;
}

await Actor.exit();

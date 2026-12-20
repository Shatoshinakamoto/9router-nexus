/**
 * Network Wallet page (NSR-32): the dashboard view of src/lib/networkWallet.js.
 * Server shell only; the client component talks to /api/network-wallet* (dashboard-session protected,
 * key routes loopback-only; see src/dashboardGuard.js).
 */
import NetworkWalletClient from "./NetworkWalletClient";

export default function NetworkWalletPage() {
  return <NetworkWalletClient />;
}

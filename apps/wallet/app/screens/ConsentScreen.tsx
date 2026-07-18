import React from "react";
import { View, Text, Pressable, StyleSheet, ScrollView } from "react-native";
import type { PresentationRequest } from "@privacylayer/core";

interface Props {
  request: PresentationRequest;
  /** verifier's human name resolved from the signed trust registry */
  verifierName?: string;
  onDone: () => void;
}

/**
 * The consent screen — the single most important privacy UX in the product.
 * It surfaces WHO is asking, WHAT they want, WHY (purpose per claim), and for
 * HOW LONG, before anything leaves the device (LINDDUN "Unawareness" control,
 * 04_SECURITY_HARDENING §6). Unknown/unregistered verifiers get a warning.
 */
export function ConsentScreen({ request, verifierName, onDone }: Props): React.JSX.Element {
  const known = Boolean(verifierName);
  return (
    <View style={styles.container}>
      <Text style={styles.title}>Approve data sharing?</Text>

      <View style={[styles.who, known ? styles.whoKnown : styles.whoUnknown]}>
        <Text style={styles.whoLabel}>WHO</Text>
        <Text style={styles.whoName}>{verifierName ?? "Unverified requester"}</Text>
        {!known && <Text style={styles.warn}>⚠ Not in the trust registry. Proceed with caution.</Text>}
      </View>

      <Text style={styles.sectionLabel}>WHAT & WHY</Text>
      <ScrollView style={styles.claims}>
        {request.requested.map((r) => (
          <View key={r.claim} style={styles.claimRow}>
            <Text style={styles.claim}>{r.predicate ? `Prove: ${r.claim}` : r.claim}</Text>
            <Text style={styles.purpose}>{r.purpose}</Text>
          </View>
        ))}
      </ScrollView>

      <Text style={styles.meta}>Purpose: {request.purpose}</Text>
      <Text style={styles.meta}>Valid until: {new Date(request.expiresAt).toLocaleString()}</Text>
      <Text style={styles.meta}>A signed consent receipt will be saved to your wallet.</Text>

      <View style={styles.actions}>
        <Pressable style={[styles.btn, styles.deny]} onPress={onDone}>
          <Text style={styles.btnText}>Deny</Text>
        </Pressable>
        <Pressable style={[styles.btn, styles.grant]} onPress={onDone}>
          <Text style={styles.btnText}>Approve (biometric)</Text>
        </Pressable>
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 20 },
  title: { color: "#e6edf3", fontSize: 22, fontWeight: "700", marginBottom: 16 },
  who: { borderRadius: 12, padding: 16, marginBottom: 16, borderWidth: 1 },
  whoKnown: { backgroundColor: "#0d2818", borderColor: "#2ea043" },
  whoUnknown: { backgroundColor: "#2d1618", borderColor: "#f85149" },
  whoLabel: { color: "#7d8590", fontSize: 12, letterSpacing: 1 },
  whoName: { color: "#e6edf3", fontSize: 18, fontWeight: "600", marginTop: 4 },
  warn: { color: "#f85149", marginTop: 8 },
  sectionLabel: { color: "#7d8590", fontSize: 12, letterSpacing: 1, marginBottom: 8 },
  claims: { maxHeight: 220 },
  claimRow: { backgroundColor: "#161b22", borderRadius: 10, padding: 12, marginBottom: 8 },
  claim: { color: "#58a6ff", fontWeight: "600" },
  purpose: { color: "#7d8590", marginTop: 2 },
  meta: { color: "#7d8590", marginTop: 6, fontSize: 13 },
  actions: { flexDirection: "row", marginTop: 20, gap: 12 },
  btn: { flex: 1, borderRadius: 12, padding: 16 },
  deny: { backgroundColor: "#21262d" },
  grant: { backgroundColor: "#238636" },
  btnText: { color: "white", textAlign: "center", fontWeight: "700" },
});

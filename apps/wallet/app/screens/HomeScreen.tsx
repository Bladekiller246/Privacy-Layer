import React from "react";
import { View, Text, FlatList, Pressable, StyleSheet } from "react-native";
import type { PresentationRequest, VerifiableCredential } from "@privacylayer/core";

interface Props {
  credentials?: VerifiableCredential[];
  onIncomingRequest: (request: PresentationRequest) => void;
}

/** Credential wallet home: list held credentials, scan a request. */
export function HomeScreen({ credentials = [], onIncomingRequest }: Props): React.JSX.Element {
  return (
    <View style={styles.container}>
      <Text style={styles.title}>Your Credentials</Text>
      <Text style={styles.subtitle}>Stored on this device only. Nothing on our servers.</Text>

      <FlatList
        data={credentials}
        keyExtractor={(_, i) => String(i)}
        ListEmptyComponent={<Text style={styles.empty}>No credentials yet. Accept one from an issuer.</Text>}
        renderItem={({ item }) => (
          <View style={styles.card}>
            <Text style={styles.cardType}>{item.type.filter((t) => t !== "VerifiableCredential").join(", ")}</Text>
            <Text style={styles.cardIssuer}>Issued by {item.issuer.slice(0, 24)}…</Text>
          </View>
        )}
      />

      <Pressable style={styles.scan} onPress={() => {/* open QR scanner -> onIncomingRequest(parsed) */}}>
        <Text style={styles.scanText}>Scan verifier request (QR / NFC)</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1, padding: 20 },
  title: { color: "#e6edf3", fontSize: 24, fontWeight: "700" },
  subtitle: { color: "#7d8590", marginTop: 4, marginBottom: 16 },
  empty: { color: "#7d8590", marginTop: 40, textAlign: "center" },
  card: { backgroundColor: "#161b22", borderRadius: 12, padding: 16, marginBottom: 12 },
  cardType: { color: "#2ea043", fontWeight: "600", fontSize: 16 },
  cardIssuer: { color: "#7d8590", marginTop: 4 },
  scan: { backgroundColor: "#1f6feb", borderRadius: 12, padding: 16, marginTop: 8 },
  scanText: { color: "white", textAlign: "center", fontWeight: "600" },
});

/**
 * PrivacyLayer wallet — app shell (React Native / Expo scaffold).
 *
 * This is UI scaffolding; the protocol logic lives in ../src/walletCore.ts and
 * is fully unit-tested. Screens below show the flows from the docs: holding
 * credentials, scanning a verifier request, and the consent screen that surfaces
 * WHO is asking, WHAT, WHY, and for HOW LONG before anything is shared.
 */
import React, { useState } from "react";
import { SafeAreaView, StatusBar } from "react-native";
import { HomeScreen } from "./screens/HomeScreen";
import { ConsentScreen } from "./screens/ConsentScreen";
import type { PresentationRequest } from "@privacylayer/core";

type Route = { name: "home" } | { name: "consent"; request: PresentationRequest };

export default function App(): React.JSX.Element {
  const [route, setRoute] = useState<Route>({ name: "home" });

  return (
    <SafeAreaView style={{ flex: 1, backgroundColor: "#0b1220" }}>
      <StatusBar barStyle="light-content" />
      {route.name === "home" && (
        <HomeScreen onIncomingRequest={(request) => setRoute({ name: "consent", request })} />
      )}
      {route.name === "consent" && (
        <ConsentScreen request={route.request} onDone={() => setRoute({ name: "home" })} />
      )}
    </SafeAreaView>
  );
}

/// Audited, bundled MultiSendCallOnly registrations. A configured address alone
/// is insufficient: the coordinator also checks the runtime code hash on-chain.
class SafeMultiSendDeployment {
  const SafeMultiSendDeployment({
    required this.address,
    required this.runtimeCodeHash,
    required this.version,
  });

  final String address;
  final String runtimeCodeHash;
  final String version;
}

class SafeMultiSendDeployments {
  SafeMultiSendDeployments._();

  // Source: safe-global/safe-deployments, commit
  // 7b1fb6d615ab2d2999550ec9166554b180e813e5, src/assets/v1.{3.0,4.1}/
  // multi_send_call_only.json. Only explicitly registered bundled networks are
  // enabled; a new gateway network does not inherit an Ethereum deployment.
  static const _v141Chains = <int>{
    1,
    10,
    56,
    100,
    137,
    250,
    324,
    1101,
    5000,
    8453,
    42161,
    42220,
    43114,
    59144,
    534352,
    81457,
    11155111,
  };
  static const _v141 = SafeMultiSendDeployment(
    address: '0x9641d764fc13c8b624c04430c7356c1c7c8102e2',
    runtimeCodeHash:
        '0xecd5bd14a08c5d2122379900b2f272bdf107a7e92423c10dd5fe3254386c9939',
    version: '1.4.1',
  );
  static const _v130 = SafeMultiSendDeployment(
    address: '0x40a2accbd92bca938b02010e17a5b8929b49130d',
    runtimeCodeHash:
        '0xa9865ac2d9c7a1591619b188c4d88167b50df6cc0c5327fcbd1c8c75f7c066ad',
    version: '1.3.0',
  );

  static SafeMultiSendDeployment? forChain(int chainId) =>
      _v141Chains.contains(chainId)
          ? _v141
          : chainId == 1088
              ? _v130
              : null;
}

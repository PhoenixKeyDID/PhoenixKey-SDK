/**
 * @phoenixkeydid/phoenixkey-sdk
 *
 * Identity & auth SDK for the MagicLamp / Aladin ecosystem.
 *
 * Docs: https://github.com/PhoenixKeyDID/PhoenixKey-SDK#readme
 * API:  https://api.phoenixkey.me/api/v1
 */

export { PhoenixKeyClient } from "./client";

// Modules (typing re-export — accessible via client.<module>)
export { AuthModule } from "./auth";
export { takeSameDeviceCompletion } from "./sameDevice";
export type { SameDeviceCompletion } from "./sameDevice";
export { SignRequestModule } from "./signRequest";
export type { SignSseData } from "./signRequest";
export { IdentityModule } from "./identity";
export {
  AssetModule,
  ASSET_CLASSES,
  ASSET_MINT_PREFIX,
  ASSET_ERROR_CODES,
  LOCATION_ABSENT,
  LOCATION_PRESENT,
  LOCATION_PROOF_MAX_LENGTH,
  buildAssetMintChallenge,
  isAllowedAssetClass,
} from "./asset";
export type {
  AssetClass,
  AssetMintChallengeInput,
  AssetCreateRequest,
  AssetCreateResponse,
} from "./asset";
export { ActivityModule } from "./activity";
export { SeedModule } from "./seed";
export { FeesModule } from "./fees";
export type { FeeType } from "./fees";
export { NetworkModule } from "./network";
export { SupportModule } from "./support";
export { WalletModule, PREPROD_SLOT_ORIGIN_MS, MAINNET_SLOT_ORIGIN_MS, paymentKeyHashFromAddress } from "./wallet";
export type {
  Balance,
  WalletsAll,
  WalletEntry,
  WalletAddresses,
  WalletBalances,
  MagicAccount,
  MagicAbsentReason,
  VaultLamp,
  VaultAbsentReason,
} from "./wallet";
export {
  WakemeModule,
  WAKEME_SPEND_REDEEMER_INDEX,
  WAKEME_MINT_REDEEMER_INDEX,
} from "./wakeme";
export type {
  ActivationEligibilityTicket,
  ActivationBuildRequest,
  ActivationBuildResponse,
  ActivationBatchTx,
  ActivationOutRef,
  ActivationTxSummary,
  ActivationRingStatus,
  ActivationWitness,
  ActivationPresence,
  ActivationSubmitRequest,
  ActivationSubmitResponse,
  WakemeSubmitResponse,
  RepinBuildRequest,
  RepinBuildResponse,
  WakemeActivityGate,
  WakemeVaultStatus,
  WakemeVaultMagic,
  WakemePotStatus,
  WakemeGenEntry,
} from "./wakeme";

// Deprecated aliases — one release only, then removed.
export { ActivationModule } from "./wakeme";
export type {
  ActivationSession,
  ActivationStatus,
  ActivationStatusResponse,
  ActivationEventData,
  ActivationSubmitTxResponse,
} from "./wakeme";
export { DeviceModule } from "./device";

// Guardian — mạng lưới người bảo hộ khôi phục
export { GuardianModule } from "./guardian";
export type {
  GuardianMutateParams,
  GuardianCountResult,
  GuardianEntry,
  GuardianList,
} from "./guardian";

// OrgDID — vòng đời tổ chức + Grant uỷ quyền LAMP
export { OrgModule } from "./org";
export type {
  OrgSummary,
  OrgList,
  OrgCreateParams,
  OrgCreateResult,
  OrgFounderInput,
  OrgFoundingParams,
  OrgFoundingResult,
  OrgUpgradeAuthorityParams,
  OrgUpgradeAuthorityResult,
  OrgLampGrantAction,
  OrgLampGrantParams,
  OrgLampGrant,
  OrgLampGrantSummary,
  OrgLampGrantList,
  OrgLampGrantConsumeParams,
  OrgLampGrantConsumeResult,
  OrgLampGrantRevokeParams,
  OrgLampGrantRevokeResult,
} from "./org";

// Pool + uỷ quyền stake (chỉ đọc)
export { PoolModule } from "./pool";
export type { PoolListPage, PoolDetail, DelegationStatus } from "./pool";

// Resolver W3C + JWKS
export { ResolverModule, isDeactivated, isResolved } from "./resolver";
export type {
  ResolvedDidDocument,
  DidResolutionError,
  DidResolutionMetadata,
  DidDocumentMetadata,
  DidResolutionResult,
  ResolveOptions,
  Jwks,
  JwksKey,
} from "./resolver";

// SSO — bàn giao phiên đăng nhập cho trang web bên thứ ba.
// Đây là nửa PHÍA BẠN của luồng: đẩy người dùng sang trang đăng nhập, rồi nhận
// `app_token` về ở trang callback và gỡ nó khỏi thanh địa chỉ. Nửa kia
// (`AppTokenVerifier`) nằm ở `@phoenixkeydid/phoenixkey-sdk/verifier` vì nó
// chạy trên MÁY CHỦ của bạn, không phải trong trình duyệt.
export {
  buildLoginUrl,
  createHandoffState,
  readHandoff,
  consumeHandoff,
  stripHandoffFragment,
  DEFAULT_LOGIN_URL,
  FORBIDDEN_HANDOFF_KEYS,
  HANDOFF_KEY_APP_TOKEN,
  HANDOFF_KEY_USER_DID,
  HANDOFF_KEY_STATE,
  NONCE_MAX_LENGTH,
} from "./sso";
export type {
  Handoff,
  ReadHandoffOptions,
  BuildLoginUrlParams,
} from "./sso";

// SSE primitive (advanced — for custom flows)
export { ResilientSSE } from "./sse";
export type { SseOptions } from "./sse";

// Session / linked-device storage
export {
  getSessionToken,
  setSession,
  clearSession,
  getSessionMeta,
  isLoggedIn,
  getLinkedDevice,
  setLinkedDevice,
  clearLinkedDevice,
  hasLinkedDevice,
  clearAll,
  purgeLegacy,
} from "./session";

// Types
export type {
  PhoenixKeyConfig,
  // Auth
  LoginSessionInit,
  LoginSessionStatus,
  SessionCompletion,
  SessionDelivery,
  QrPayload,
  // SSO — đổi thẻ phiên lấy thẻ app (POST /auth/token/exchange)
  TokenExchangeParams,
  TokenExchangeResponse,
  TokenExchangeResult,
  // Sign Request
  SignIntent,
  SignRequestCreate,
  SignRequestPayload,
  SignedEventData,
  CancelledEventData,
  // Identity
  IdentityRegisterRequest,
  IdentityRegisterResponse,
  IdentityPubkey,
  IdentityStatus,
  IdentityHealth,
  UsernameResolve,
  W3CDIDDocument,
  // Activity
  ActivityLogItem,
  ActivityLogPage,
  ActivityLogQuery,
  // Misc
  FeeEstimate,
  LampNetNode,
  LampNetNodes,
  SupportSession,
  // SSE
  SseEvent,
  SseHandlers,
  // Storage
  SessionMeta,
  LinkedDevice,
  // Device / key role (multi-device sessions)
  KeyRole,
  DeviceView,
  DeviceListResponse,
} from "./types";

// Errors
export { PhoenixKeyError } from "./types";

// Device / key role helpers (fail-safe — see docstrings in types.ts)
export { keyRoleFromClaim, keyRoleAtLeast } from "./types";

// Fetcher (advanced — typically not needed)
export { ERROR_CODE_MAP } from "./fetcher";

export { OFFCHAIN_NETWORK_PREFIX, wrapOffchainMessage } from "./internal/offchainNetwork";
export type { CardanoNetwork } from "./internal/offchainNetwork";

export {
  EggAddressFormatError,
  encodeEnterpriseScriptAddress,
  assertEggAddressShape,
  isEggAddressShape,
  displayEggAddress,
} from "./eggAddress";
export type { EggNetwork, EggAddress, EggAddressDisplay, EggAddressErrorCode } from "./eggAddress";

// Headless device enrollment (VM, container, CI runner, server)
export {
  DeviceEnrollmentModule,
  DEVICE_POP_PREFIX,
  DEVICE_OFFER_POLL_PREFIX,
  DEVICE_OFFER_REJECT_PREFIX,
  DEVICE_OFFER_CHECK_PREFIX,
  DEVICE_ENROLLMENT_LINK_PREFIX,
  buildDeviceProofMessage,
  buildDeviceClaimMessage,
  buildDeviceEnrollmentLink,
  parseDeviceEnrollmentLink,
  deviceEnrollmentCheckCode,
} from "./enrollment";
export type {
  DeviceKeyType,
  DeviceSigner,
  DeviceProofInput,
  DeviceClaimInput,
  DeviceEnrollmentLink,
  DeviceEnrollmentOffer,
  DeviceEnrollmentStatus,
  DeviceVerification,
} from "./enrollment";

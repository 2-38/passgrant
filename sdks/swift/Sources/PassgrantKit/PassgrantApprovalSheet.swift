#if canImport(SwiftUI)
import Foundation
import SwiftUI

/// Language selector for `PassgrantApprovalSheet`.
public enum PassgrantLocale: Sendable, Equatable {
    case system
    case english
    case japanese

    fileprivate var isJapanese: Bool {
        switch self {
        case .japanese:
            return true
        case .english:
            return false
        case .system:
            return Locale.preferredLanguages.first?.lowercased().hasPrefix("ja") == true
        }
    }
}

/// Terminal outcome emitted when a human finishes interacting with `PassgrantApprovalSheet`.
public enum PassgrantApprovalOutcome: Sendable, Equatable {
    case approved(PassgrantDecisionResponse)
    case rejected(PassgrantDecisionResponse)
    case revoked(PassgrantRevokeResponse)
}

/// Observable state machine backing `PassgrantApprovalSheet`.
@available(iOS 16.0, macOS 13.0, *)
@MainActor
public final class PassgrantApprovalViewModel: ObservableObject {
    @Published public private(set) var record: PassgrantApprovalRecord?
    @Published public private(set) var isLoading = false
    @Published public private(set) var isSubmitting = false
    @Published public private(set) var errorMessage: String?
    @Published public private(set) var outcome: PassgrantApprovalOutcome?

    private let client: PassgrantApproverClient
    private let approvalId: String
    private let expectedActionDigest: String?

    public init(
        client: PassgrantApproverClient,
        approvalId: String,
        expectedActionDigest: String? = nil,
        initialRecord: PassgrantApprovalRecord? = nil
    ) {
        self.client = client
        self.approvalId = approvalId
        self.expectedActionDigest = expectedActionDigest
        self.record = initialRecord
    }

    public func load() async {
        isLoading = true
        errorMessage = nil
        do {
            record = try await client.fetchApproval(
                id: approvalId,
                expectedActionDigest: expectedActionDigest
            )
        } catch {
            errorMessage = error.localizedDescription
        }
        isLoading = false
    }

    public func approve() async {
        guard let record else { return }
        isSubmitting = true
        errorMessage = nil
        do {
            let response = try await client.approve(
                record: record,
                expectedActionDigest: expectedActionDigest
            )
            outcome = .approved(response)
        } catch {
            errorMessage = error.localizedDescription
        }
        isSubmitting = false
    }

    public func reject() async {
        guard let record else { return }
        isSubmitting = true
        errorMessage = nil
        do {
            let response = try await client.reject(
                record: record,
                expectedActionDigest: expectedActionDigest
            )
            outcome = .rejected(response)
        } catch {
            errorMessage = error.localizedDescription
        }
        isSubmitting = false
    }

    public func triggerKillSwitch(reason: String = "kill_switch_from_ios_sheet") async {
        guard let record else { return }
        isSubmitting = true
        errorMessage = nil
        do {
            let response = try await client.revokeRootMandate(
                rootMandateId: record.rootMandateId,
                rpId: record.webauthn.rpId,
                allowCredentials: record.webauthn.allowCredentials ?? [],
                reason: reason
            )
            outcome = .revoked(response)
        } catch {
            errorMessage = error.localizedDescription
        }
        isSubmitting = false
    }
}

/// Ready-to-use SwiftUI Step-Up Approval Sheet displaying WYSIWYS summary,
/// verification code (`XXXX-XXXX`), `actionDigest`, and Passkey actions (Approve / Reject / Kill Switch).
@available(iOS 16.0, macOS 13.0, *)
public struct PassgrantApprovalSheet: View {
    @ObservedObject private var viewModel: PassgrantApprovalViewModel
    private let locale: PassgrantLocale
    private let onComplete: ((PassgrantApprovalOutcome) -> Void)?

    @State private var showFullDigest = false
    @State private var confirmKillSwitch = false

    public init(
        viewModel: PassgrantApprovalViewModel,
        locale: PassgrantLocale = .system,
        onComplete: ((PassgrantApprovalOutcome) -> Void)? = nil
    ) {
        self.viewModel = viewModel
        self.locale = locale
        self.onComplete = onComplete
    }

    private var ja: Bool { locale.isJapanese }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if viewModel.isLoading && viewModel.record == nil {
                        HStack(spacing: 12) {
                            ProgressView()
                            Text(ja ? "承認リクエストを読み込み中..." : "Loading approval request...")
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.vertical, 40)
                    } else if let record = viewModel.record {
                        verificationCodeBanner(record)
                        summaryCard(record)
                        digestDisclosure(record)
                        if let errorMessage = viewModel.errorMessage {
                            errorBanner(errorMessage)
                        }
                        if let outcome = viewModel.outcome {
                            outcomeBanner(outcome)
                        } else {
                            actionButtons(record)
                        }
                    } else if let errorMessage = viewModel.errorMessage {
                        errorBanner(errorMessage)
                        Button(ja ? "再読み込み" : "Retry") {
                            Task { await viewModel.load() }
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding()
            }
            .navigationTitle(ja ? "Passgrant 承認確認" : "Passgrant Approval")
            .task {
                if viewModel.record == nil {
                    await viewModel.load()
                }
            }
            .onChange(of: viewModel.outcome) { newValue in
                if let newValue {
                    onComplete?(newValue)
                }
            }
            .confirmationDialog(
                ja ? "このエージェント権限を即時失効しますか？" : "Revoke this agent mandate immediately?",
                isPresented: $confirmKillSwitch,
                titleVisibility: .visible
            ) {
                Button(ja ? "緊急停止を実行" : "Execute Kill Switch", role: .destructive) {
                    Task { await viewModel.triggerKillSwitch() }
                }
                Button(ja ? "キャンセル" : "Cancel", role: .cancel) {}
            } message: {
                Text(
                    ja
                    ? "ルート委任とその配下のすべてのサブエージェントが即座に停止します。"
                    : "This immediately invalidates the root mandate and all offline sub-mandates in O(1)."
                )
            }
        }
    }

    private func verificationCodeBanner(_ record: PassgrantApprovalRecord) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(ja ? "確認コード (Verification Code)" : "Verification Code")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(record.verificationCode)
                .font(.system(.title, design: .monospaced).bold())
                .tracking(2)
            Text(
                ja
                ? "エージェント端末に表示されたコードと一致することを確認してください。"
                : "Verify this code matches the code shown on your agent terminal."
            )
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
    }

    private func summaryCard(_ record: PassgrantApprovalRecord) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(record.agentName)
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if let risk = record.summary.risk {
                    riskBadge(risk)
                }
            }

            Text(record.summary.title)
                .font(.headline)

            if let description = record.summary.description {
                Text(description)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            Divider()

            metadataRow(label: ja ? "リクエスト" : "Request", value: "\(record.method) \(record.path)")
            metadataRow(label: ja ? "スコープ" : "Scope", value: record.scope)
            if let resource = record.summary.resource {
                metadataRow(label: ja ? "対象リソース" : "Resource", value: resource)
            }
            if let amount = record.summary.amount {
                metadataRow(label: ja ? "金額" : "Amount", value: amount)
            }
            if let fields = record.summary.fields {
                ForEach(Array(fields.enumerated()), id: \.offset) { _, field in
                    metadataRow(label: field.label, value: field.value)
                }
            }
        }
        .padding()
        .background(.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
    }

    private func riskBadge(_ risk: PassgrantRiskLevel) -> some View {
        let color: Color
        let label: String
        switch risk {
        case .high:
            color = .red
            label = ja ? "高リスク" : "HIGH RISK"
        case .medium:
            color = .orange
            label = ja ? "中リスク" : "MEDIUM RISK"
        case .low:
            color = .green
            label = ja ? "低リスク" : "LOW RISK"
        }
        return Text(label)
            .font(.caption2.weight(.bold))
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(color.opacity(0.15), in: Capsule())
            .foregroundStyle(color)
    }

    private func metadataRow(label: String, value: String) -> some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
                .frame(width: 92, alignment: .leading)
            Text(value)
                .font(.caption)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func digestDisclosure(_ record: PassgrantApprovalRecord) -> some View {
        DisclosureGroup(
            ja ? "署名ダイジェスト (actionDigest)" : "Action Digest (SHA-256)",
            isExpanded: $showFullDigest
        ) {
            VStack(alignment: .leading, spacing: 4) {
                Text(record.actionDigest)
                    .font(.system(.caption2, design: .monospaced))
                    .textSelection(.enabled)
                Text("RP ID: \(record.webauthn.rpId) · Root: \(record.rootMandateId)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .padding(.top, 4)
        }
        .padding()
        .background(.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 12))
    }

    private func errorBanner(_ message: String) -> some View {
        Text(message)
            .font(.footnote)
            .foregroundStyle(.red)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
            .background(.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
    }

    private func outcomeBanner(_ outcome: PassgrantApprovalOutcome) -> some View {
        let message: String
        let color: Color
        switch outcome {
        case .approved:
            message = ja ? "パスキーで承認しました。" : "Approved with Passkey."
            color = .green
        case .rejected:
            message = ja ? "リクエストを拒否しました。" : "Request rejected."
            color = .orange
        case .revoked:
            message = ja ? "緊急停止を実行し、エージェントを失効しました。" : "Kill Switch executed. Mandate revoked."
            color = .red
        }
        return Text(message)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(color)
            .frame(maxWidth: .infinity, alignment: .center)
            .padding()
            .background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
    }

    private func actionButtons(_ record: PassgrantApprovalRecord) -> some View {
        let disabled = viewModel.isSubmitting || record.status != .pending || record.rootMandateRevoked
        return VStack(spacing: 10) {
            Button {
                Task { await viewModel.approve() }
            } label: {
                HStack {
                    if viewModel.isSubmitting {
                        ProgressView()
                    }
                    Text(ja ? "パスキーで承認" : "Approve with Passkey")
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(disabled)

            Button {
                Task { await viewModel.reject() }
            } label: {
                Text(ja ? "拒否" : "Reject")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
            .disabled(disabled)

            Button(role: .destructive) {
                confirmKillSwitch = true
            } label: {
                Text(ja ? "緊急停止 / Kill Switch" : "Kill Switch (Revoke Agent)")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.regular)
            .disabled(viewModel.isSubmitting || record.rootMandateRevoked)
        }
    }
}
#endif

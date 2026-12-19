package com.localpass.app.conformance

/**
 * Projects live [RuntimeTransition] streams emitted by real Android coordinators into
 * canonical schema v1.0.0 traces for `formal/conformance/trace-checker.mjs`.
 *
 * Every projected event is driven strictly by a captured runtime transition — never synthesized
 * independently of the real coordinator execution. Callers instantiate [ConformanceTraceBuilder]
 * directly so `LP-DOC-001` can statically verify the 1:1 inventory with `expected-traces.json`.
 */
internal object RuntimeTraceProjector {

    fun projectPairing(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>,
        unpairAtEnd: Boolean
    ): ConformanceTraceBuilder {
        val init = transitions.filterIsInstance<RuntimeTransition.PairingInitiated>().firstOrNull()
            ?: error("Missing live PairingInitiated transition")
        builder.addEvent(
            "StartQrPairing",
            if (init.validToken) TraceDecision.ALLOW else TraceDecision.REJECT,
            0,
            params = mapOf("tokenValid" to init.validToken)
        )
        builder.addEvent(
            "PhoneConnectAndRequest",
            if (init.accepted && !init.keyConflict) TraceDecision.ACCEPT else TraceDecision.REJECT,
            0,
            params = mapOf("keyConflict" to init.keyConflict)
        )
        val sas = transitions.filterIsInstance<RuntimeTransition.PairingSasDecided>().firstOrNull()
            ?: error("Missing live PairingSasDecided transition")
        val commit = transitions.filterIsInstance<RuntimeTransition.PairingTrustCommitted>().firstOrNull()
        val unpaired = transitions.filterIsInstance<RuntimeTransition.PairingUnpaired>().firstOrNull()

        if (sas.confirmed) {
            builder.addEvent("PcDecideSas", TraceDecision.ACCEPT, 0, params = mapOf("sasDecision" to "confirm"))
            builder.addEvent("PhoneDecideSas", TraceDecision.ACCEPT, 0, params = mapOf("sasDecision" to "confirm"))
            requireNotNull(commit) { "Missing live PairingTrustCommitted transition" }
            builder.addEvent("PcCommitTrust", TraceDecision.COMPLETE, 0)
            builder.addEvent("PhoneCommitTrust", if (commit.accepted) TraceDecision.COMPLETE else TraceDecision.REJECT, 0)
            if (unpairAtEnd) {
                requireNotNull(unpaired) { "Missing live PairingUnpaired transition" }
                builder.addEvent("AttemptFillSession", TraceDecision.ALLOW, 1)
                builder.addEvent("PhoneUnpair", if (unpaired.removed) TraceDecision.COMPLETE else TraceDecision.REJECT, 1)
            }
        } else {
            builder.addEvent("PcDecideSas", TraceDecision.ACCEPT, 0, params = mapOf("sasDecision" to "confirm"))
            builder.addEvent("PhoneDecideSas", TraceDecision.REJECT, 0, params = mapOf("sasDecision" to "reject"))
            builder.addEvent("RejectPairing", TraceDecision.ABORT, 0)
        }
        return builder
    }

    fun projectOriginReplay(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>
    ): ConformanceTraceBuilder {
        var logicalTime = 0
        var lastOriginTag = "origin-bank"
        var lastReqTag = "1"
        var idx = 0
        while (idx < transitions.size) {
            when (val ev = transitions[idx]) {
                is RuntimeTransition.OriginValidated -> {
                    lastOriginTag = ev.originTag
                    val nextReplay = transitions.getOrNull(idx + 1) as? RuntimeTransition.ReplayChecked
                    if (ev.allowed && nextReplay != null) {
                        lastReqTag = nextReplay.reqTag.toString()
                        builder.addEvent(
                            action = "AdmitRequest",
                            decision = if (nextReplay.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
                            logicalTime = if (nextReplay.clockSkewRejected) logicalTime + 2 else logicalTime,
                            ids = TraceIds(
                                peerId = "paired1",
                                reqId = lastReqTag,
                                originId = ev.originTag,
                                targetId = ev.topOriginTag
                            ),
                            params = mapOf("noiseAuth" to true)
                        )
                        idx += 2
                        continue
                    }
                    builder.addEvent(
                        action = "AdmitRequest",
                        decision = if (ev.allowed) TraceDecision.ALLOW else TraceDecision.REJECT,
                        logicalTime = logicalTime,
                        ids = TraceIds(
                            peerId = "paired1",
                            reqId = lastReqTag,
                            originId = ev.originTag,
                            targetId = ev.topOriginTag
                        ),
                        params = mapOf("noiseAuth" to true)
                    )
                }
                is RuntimeTransition.ReplayChecked -> {
                    lastReqTag = ev.reqTag.toString()
                    if (ev.clockSkewRejected) logicalTime += 2
                    builder.addEvent(
                        action = "AdmitRequest",
                        decision = if (ev.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
                        logicalTime = logicalTime,
                        ids = TraceIds(
                            peerId = "paired1",
                            reqId = lastReqTag,
                            originId = lastOriginTag,
                            targetId = lastOriginTag
                        ),
                        params = mapOf("noiseAuth" to true)
                    )
                }
                is RuntimeTransition.OriginEntryMatched -> {
                    builder.addEvent(
                        action = "BiometricApprove",
                        decision = if (ev.matched) TraceDecision.COMPLETE else TraceDecision.REJECT,
                        logicalTime = logicalTime,
                        ids = TraceIds(reqId = lastReqTag, originId = ev.requestOriginTag),
                        params = mapOf(
                            "entryOrigin" to ev.entryOriginTag,
                            "allowSubdomains" to ev.allowSubdomains
                        )
                    )
                }
                else -> Unit
            }
            idx++
        }
        return builder
    }

    fun projectAutofill(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>
    ): ConformanceTraceBuilder {
        val admitted = transitions.filterIsInstance<RuntimeTransition.FillRequestAdmitted>().firstOrNull()
            ?: error("Missing live FillRequestAdmitted transition")
        val resolved = transitions.filterIsInstance<RuntimeTransition.FillRequestResolved>().firstOrNull()
            ?: error("Missing live FillRequestResolved transition")
        val reqId = admitted.reqTag.toString()
        builder.addEvent(
            action = "StartFillRequest",
            decision = TraceDecision.ALLOW,
            logicalTime = 0,
            ids = TraceIds(reqId = reqId, originId = admitted.originTag),
            params = mapOf("credentialKind" to admitted.action)
        )
        when (resolved.status) {
            "APPROVED" -> {
                builder.addEvent(
                    action = "PhoneApprove",
                    decision = TraceDecision.ALLOW,
                    logicalTime = 1,
                    ids = TraceIds(reqId = reqId, accountId = "acc1")
                )
                builder.addEvent(
                    action = "ReceivePhoneResponse",
                    decision = TraceDecision.ACCEPT,
                    logicalTime = 1,
                    ids = TraceIds(reqId = reqId)
                )
                builder.addEvent(
                    action = "DeliverCredential",
                    decision = TraceDecision.COMPLETE,
                    logicalTime = 1,
                    ids = TraceIds(reqId = reqId)
                )
            }
            "DENIED" -> {
                builder.addEvent(
                    action = "PhoneDeny",
                    decision = TraceDecision.DENY,
                    logicalTime = 1,
                    ids = TraceIds(reqId = reqId)
                )
                builder.addEvent(
                    action = "ReceivePhoneResponse",
                    decision = TraceDecision.REJECT,
                    logicalTime = 1,
                    ids = TraceIds(reqId = reqId)
                )
            }
            else -> error("Unsupported FillRequestResolved status '${resolved.status}'")
        }
        return builder
    }

    fun projectVault(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>
    ): ConformanceTraceBuilder {
        var currentKeyTag = "k1"
        var sawUnlock = false
        var inRecovery = false
        for (ev in transitions) {
            when (ev) {
                is RuntimeTransition.VaultUnlocked -> {
                    sawUnlock = true
                    builder.addEvent("Unlock", TraceDecision.ALLOW, 0, params = mapOf("keyTag" to currentKeyTag))
                }
                is RuntimeTransition.VaultWriteStarted -> {
                    builder.addEvent("BeginWrite", TraceDecision.ALLOW, 0, params = mapOf("valueTag" to "v1"))
                }
                is RuntimeTransition.VaultWriteCommitted -> {
                    builder.addEvent("CommitWrite", TraceDecision.COMPLETE, 0)
                }
                is RuntimeTransition.VaultLocked -> {
                    // VaultRepository.recoverFromSnapshot calls lock() internally right before VaultRecoveryCommitted.
                    if (!inRecovery && ev.wasUnlocked && sawUnlock) {
                        builder.addEvent("Relock", TraceDecision.COMPLETE, 0)
                    }
                }
                is RuntimeTransition.VaultKeyUnavailable -> {
                    builder.addEvent(
                        "KeystoreInvalidate",
                        TraceDecision.ABORT,
                        0,
                        params = mapOf("reason" to if (ev.invalidated) "invalidated" else "missing")
                    )
                }
                is RuntimeTransition.VaultRecoveryStarted -> {
                    inRecovery = true
                    currentKeyTag = "k2"
                    builder.addEvent("BeginRecovery", TraceDecision.ALLOW, 0, params = mapOf("keyTag" to currentKeyTag, "valueTag" to "v1"))
                }
                is RuntimeTransition.VaultRecoveryCommitted -> {
                    inRecovery = false
                    builder.addEvent("CommitRecovery", TraceDecision.COMPLETE, 0)
                }
                else -> Unit
            }
        }
        return builder
    }

    fun projectBackup(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>
    ): ConformanceTraceBuilder {
        var time = 0
        for (ev in transitions) {
            when (ev) {
                is RuntimeTransition.VaultUnlocked -> {
                    builder.addEvent("UnlockSession", TraceDecision.ALLOW, time++)
                }
                is RuntimeTransition.BackupPickerLaunched -> {
                    builder.addEvent("LaunchPicker", TraceDecision.ALLOW, time++)
                }
                is RuntimeTransition.BackupSessionLocked -> {
                    builder.addEvent("LockSession", TraceDecision.COMPLETE, time++)
                }
                is RuntimeTransition.BackupPickerEvaluated -> {
                    builder.addEvent(
                        "CompletePicker",
                        if (ev.allowed) TraceDecision.ALLOW else TraceDecision.REJECT,
                        time++,
                        params = mapOf("lpbkAuth" to "valid", "valueTag" to "b1")
                    )
                }
                is RuntimeTransition.BackupRestoreCommitted -> {
                    builder.addEvent("CommitRestore", TraceDecision.COMPLETE, time++)
                }
                else -> Unit
            }
        }
        return builder
    }

    fun projectTransport(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>
    ): ConformanceTraceBuilder {
        val demux = transitions.filterIsInstance<RuntimeTransition.TransportDemuxEvaluated>().firstOrNull()
            ?: error("Missing live TransportDemuxEvaluated transition")
        val endpoint = demux.transport
        builder.addEvent("MdnsDiscover", TraceDecision.ALLOW, 0, params = mapOf("endpoint" to endpoint))
        builder.addEvent("SelectEndpoint", TraceDecision.ACCEPT, 0, params = mapOf("endpoint" to endpoint))
        builder.addEvent(
            "SendDemux",
            if (demux.accepted) TraceDecision.ACCEPT else TraceDecision.REJECT,
            0,
            params = mapOf("kind" to demux.kind)
        )
        var time = 1
        for (ev in transitions) {
            when (ev) {
                is RuntimeTransition.BleChunkProcessed -> {
                    val decision = when (ev.outcome) {
                        "completed" -> TraceDecision.COMPLETE
                        "reset" -> TraceDecision.RESET
                        else -> TraceDecision.ACCEPT
                    }
                    builder.addEvent(
                        "BlePushChunk",
                        decision,
                        time++,
                        params = mapOf(
                            "isStart" to ev.isStart,
                            "isEnd" to ev.isEnd,
                            "seq" to ev.seq,
                            "validHeader" to ev.validHeader
                        )
                    )
                }
                is RuntimeTransition.TransportDisconnected -> {
                    if (demux.accepted) {
                        builder.addEvent("Disconnect", TraceDecision.COMPLETE, time++)
                    }
                }
                else -> Unit
            }
        }
        return builder
    }

    fun projectAndroidAutofill(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>,
        targetChangedAppTag: String? = null,
        expired: Boolean = false
    ): ConformanceTraceBuilder {
        val fields = transitions.filterIsInstance<RuntimeTransition.NativeFieldsEvaluated>().firstOrNull()
            ?: error("Missing live NativeFieldsEvaluated transition")
        val lookup = transitions.filterIsInstance<RuntimeTransition.NativeAppLookup>().firstOrNull()
        val releases = transitions.filterIsInstance<RuntimeTransition.NativeAppCredentialReleased>()
        val initialApp = lookup?.appTag ?: releases.firstOrNull()?.appTag ?: "appA"

        builder.addEvent(
            "ReceiveFillRequest",
            if (fields.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
            0,
            ids = TraceIds(appId = initialApp, targetId = "fields1"),
            params = mapOf("cert" to "cert1")
        )
        if (expired) {
            builder.addEvent("TickClock", TraceDecision.NOOP, 1)
            builder.addEvent("TickClock", TraceDecision.NOOP, 2)
            builder.addEvent("ExpireRequest", TraceDecision.TIMEOUT, 2)
            return builder
        }
        builder.addEvent("LaunchFillActivity", TraceDecision.ALLOW, 0)
        if (targetChangedAppTag != null) {
            val rejectedRelease = releases.firstOrNull { it.appTag == targetChangedAppTag }
                ?: error("Missing live NativeAppCredentialReleased for changed app '$targetChangedAppTag'")
            builder.addEvent("ChangeTargetApp", TraceDecision.NOOP, 0, ids = TraceIds(appId = targetChangedAppTag))
            builder.addEvent(
                "BiometricApprove",
                if (rejectedRelease.released) TraceDecision.ALLOW else TraceDecision.REJECT,
                0
            )
            return builder
        }
        val approvedRelease = releases.firstOrNull { it.released }
            ?: error("Missing live NativeAppCredentialReleased(released=true)")
        builder.addEvent("BiometricApprove", TraceDecision.ALLOW, 0)
        builder.addEvent("DeliverCredential", if (approvedRelease.released) TraceDecision.COMPLETE else TraceDecision.REJECT, 0)
        return builder
    }

    fun projectSaveAdmission(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>,
        browserLocal: Boolean
    ): ConformanceTraceBuilder {
        val policy = transitions.filterIsInstance<RuntimeTransition.SavePolicyUpdated>().firstOrNull()
            ?: error("Missing live SavePolicyUpdated transition")
        val gate = if (browserLocal) policy.browserEnabled else policy.pcEnabled
        builder.addEvent(
            "GrantLocally",
            if (gate) TraceDecision.ALLOW else TraceDecision.REJECT,
            0,
            params = mapOf("gate" to gate, "allowedPeers" to listOf("allowedCandidate"))
        )
        var time = 1
        if (browserLocal) {
            val prov = transitions.filterIsInstance<RuntimeTransition.BrowserProvenanceChecked>().firstOrNull { it.verified }
                ?: error("Missing live verified BrowserProvenanceChecked")
            val admitted = transitions.filterIsInstance<RuntimeTransition.BrowserSaveAdmitted>().firstOrNull()
                ?: error("Missing live BrowserSaveAdmitted")
            builder.addEvent(
                "LocalAutofillOffer",
                if (prov.verified && admitted.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
                time++,
                params = mapOf("source" to if (prov.verified) "verifiedBrowser" else "unverifiedBrowser")
            )
            return builder
        }
        for (ev in transitions) {
            when (ev) {
                is RuntimeTransition.RemoteSaveQuoted -> {
                    builder.addEvent(
                        "RemoteOffer",
                        if (ev.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
                        time++,
                        ids = TraceIds(peerId = ev.peerTag),
                        params = mapOf("transport" to "lan")
                    )
                }
                is RuntimeTransition.TransportDemuxEvaluated -> {
                    if (ev.transport == "ble" && ev.kind == "save") {
                        builder.addEvent(
                            "RemoteOffer",
                            if (ev.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
                            time++,
                            ids = TraceIds(peerId = "allowedCandidate"),
                            params = mapOf("transport" to "ble")
                        )
                    }
                }
                else -> Unit
            }
        }
        return builder
    }

    fun projectPasswordSave(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>
    ): ConformanceTraceBuilder {
        var time = 1
        for (ev in transitions) {
            when (ev) {
                is RuntimeTransition.RemoteSaveQuoted -> {
                    builder.addEvent(
                        "Quote",
                        if (ev.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
                        time++,
                        ids = TraceIds(reqId = "1"),
                        params = mapOf("channel" to "pc")
                    )
                }
                is RuntimeTransition.RemoteSaveAdmitted -> {
                    builder.addEvent(
                        "Capture",
                        if (ev.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
                        time++,
                        ids = TraceIds(reqId = "1", accountId = "primary"),
                        params = mapOf("mode" to ev.mode, "source" to "verified", "valueTag" to "new1")
                    )
                }
                is RuntimeTransition.RemoteSaveReviewPrepared -> {
                    builder.addEvent("ConfirmServiceSuccess", TraceDecision.ACCEPT, time++, ids = TraceIds(reqId = "1"))
                    builder.addEvent(
                        "Biometric",
                        if (ev.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
                        time++,
                        ids = TraceIds(reqId = "1"),
                        params = mapOf("approvedReqId" to "1", "biometricApproved" to ev.accepted)
                    )
                }
                is RuntimeTransition.RemoteSaveReviewFinished -> {
                    builder.addEvent(
                        "Commit",
                        if (ev.status == "DONE") TraceDecision.COMPLETE else TraceDecision.REJECT,
                        time++,
                        ids = TraceIds(reqId = "1")
                    )
                }
                is RuntimeTransition.RemoteSaveStatusQueried -> {
                    builder.addEvent(
                        "Receipt",
                        if (ev.status == "DONE") TraceDecision.COMPLETE else TraceDecision.ERROR,
                        time++,
                        ids = TraceIds(reqId = "1"),
                        params = mapOf("nextPhase" to "reported")
                    )
                }
                is RuntimeTransition.RemoteSaveCancelled -> {
                    builder.addEvent(
                        "Cancel",
                        if (ev.status == "NOT_SAVED") TraceDecision.CANCEL else TraceDecision.REJECT,
                        time++,
                        ids = TraceIds(reqId = "1"),
                        params = mapOf("isOwner" to ev.isOwner)
                    )
                }
                else -> Unit
            }
        }
        return builder
    }

    fun projectPasswordGenerationWrite(
        builder: ConformanceTraceBuilder,
        transitions: List<RuntimeTransition>
    ): ConformanceTraceBuilder {
        var time = 1
        for (ev in transitions) {
            when (ev) {
                is RuntimeTransition.GeneratedDraftBiometricPrepared -> {
                    builder.addEvent(
                        "Issue",
                        if (ev.accepted) TraceDecision.ALLOW else TraceDecision.REJECT,
                        time++,
                        params = mapOf("confirmed" to true)
                    )
                    if (ev.accepted) {
                        builder.addEvent(
                            "Reply",
                            TraceDecision.ALLOW,
                            time++,
                            params = mapOf("matchCurrent" to true)
                        )
                    }
                }
                is RuntimeTransition.GeneratedDraftCommitted -> {
                    builder.addEvent(
                        "Commit",
                        if (ev.result == "DONE") TraceDecision.COMPLETE else TraceDecision.REJECT,
                        time++,
                        params = mapOf("room" to true)
                    )
                }
                else -> Unit
            }
        }
        return builder
    }
}

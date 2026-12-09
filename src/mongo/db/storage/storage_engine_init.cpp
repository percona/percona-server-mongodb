/**
 *    Copyright (C) 2018-present MongoDB, Inc.
 *
 *    This program is free software: you can redistribute it and/or modify
 *    it under the terms of the Server Side Public License, version 1,
 *    as published by MongoDB, Inc.
 *
 *    This program is distributed in the hope that it will be useful,
 *    but WITHOUT ANY WARRANTY; without even the implied warranty of
 *    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *    Server Side Public License for more details.
 *
 *    You should have received a copy of the Server Side Public License
 *    along with this program. If not, see
 *    <http://www.mongodb.com/licensing/server-side-public-license>.
 *
 *    As a special exception, the copyright holders give permission to link the
 *    code of portions of this program with the OpenSSL library under certain
 *    conditions as described in each individual source file and distribute
 *    linked combinations including the program with the OpenSSL library. You
 *    must comply with the Server Side Public License in all respects for
 *    all of the code used other than as permitted herein. If you modify file(s)
 *    with this exception, you may extend this exception to your version of the
 *    file(s), but you are not obligated to do so. If you do not wish to do so,
 *    delete this exception statement from your version. If you delete this
 *    exception statement from all source files in the program, then also delete
 *    it in the license file.
 */


#include "mongo/platform/basic.h"

#include "mongo/db/storage/storage_engine_init.h"

#include <cstdlib>
#include <map>
#include <memory>

#include "mongo/base/init.h"
#include "mongo/bson/bsonmisc.h"
#include "mongo/bson/bsonobjbuilder.h"
#include "mongo/db/concurrency/lock_state.h"
#include "mongo/db/encryption/encryption_options.h"
#include "mongo/db/encryption/key_id.h"
#include "mongo/db/exec/scoped_timer.h"
#include "mongo/db/operation_context.h"
#include "mongo/db/storage/control/storage_control.h"
#include "mongo/db/storage/execution_control/concurrency_adjustment_parameters_gen.h"
#include "mongo/db/storage/master_key_rotation_completed.h"
#include "mongo/db/storage/recovery_unit_noop.h"
#include "mongo/db/storage/storage_engine_change_context.h"
#include "mongo/db/storage/storage_engine_feature_flags_gen.h"
#include "mongo/db/storage/storage_engine_lock_file.h"
#include "mongo/db/storage/storage_engine_metadata.h"
#include "mongo/db/storage/storage_engine_parameters_gen.h"
#include "mongo/db/storage/storage_options.h"
#include "mongo/db/storage/storage_parameters_gen.h"
#include "mongo/db/storage/storage_repair_observer.h"
#include "mongo/logv2/log.h"
#include "mongo/util/assert_util.h"
#include "mongo/util/concurrency/priority_ticketholder.h"
#include "mongo/util/concurrency/semaphore_ticketholder.h"
#include "mongo/util/concurrency/ticketholder.h"
#include "mongo/util/quick_exit.h"
#include "mongo/util/str.h"

#define MONGO_LOGV2_DEFAULT_COMPONENT ::mongo::logv2::LogComponent::kStorage


namespace mongo {

namespace {
/**
 * Creates the lock file used to prevent concurrent processes from accessing the data files,
 * as appropriate.
 */
void createLockFile(ServiceContext* service);

void writeMetadata(std::unique_ptr<StorageEngineMetadata> metadata,
                   const StorageEngine::Factory* factory,
                   const StorageGlobalParams& params,
                   const encryption::KeyId* futureConfigured,
                   StorageEngineInitFlags initFlags,
                   ServiceContext* service,
                   BSONObjBuilder* startupTimeElapsedBuilder) {
    if ((initFlags & StorageEngineInitFlags::kSkipMetadataFile) != StorageEngineInitFlags{}) {
        return;
    }
    bool metadataNeedsWriting = false;
    BSONObj options =
        metadata ? metadata->getStorageEngineOptions() : factory->createMetadataOptions(params);
    if (!metadata) {
        metadataNeedsWriting = true;
        metadata = std::make_unique<StorageEngineMetadata>(storageGlobalParams.dbpath);
        metadata->setStorageEngine(factory->getCanonicalName().toString());
    }
    if (futureConfigured) {
        metadataNeedsWriting = true;
        BSONObjBuilder bob(options.removeField("encryption"));
        BSONObjBuilder sub = bob.subobjStart("encryption");
        futureConfigured->serializeToStorageEngineEncryptionOptions(&sub);
        sub.done();
        options = bob.obj();
    }
    metadata->setStorageEngineOptions(options);
    if (metadataNeedsWriting) {
        auto scopedTimer =
            createTimeElapsedBuilderScopedTimer(service->getFastClockSource(),
                                                "Write a new metadata for storage engine",
                                                startupTimeElapsedBuilder);
        uassertStatusOK(metadata->write());
    }
}
}  // namespace

StorageEngine::LastShutdownState initializeStorageEngine(
    OperationContext* opCtx,
    const StorageEngineInitFlags initFlags,
    BSONObjBuilder* startupTimeElapsedBuilder) {
    ServiceContext* service = opCtx->getServiceContext();

    if (storageGlobalParams.restore) {
        uassert(6260400,
                "Cannot use --restore when the 'featureFlagSelectiveBackup' is disabled",
                feature_flags::gSelectiveBackup.isEnabledAndIgnoreFCVUnsafeAtStartup());
    }

    // This should be set once.
    if ((initFlags & StorageEngineInitFlags::kForRestart) == StorageEngineInitFlags{})
        invariant(!service->getStorageEngine());

    if ((initFlags & StorageEngineInitFlags::kAllowNoLockFile) == StorageEngineInitFlags{}) {
        auto scopedTimer = createTimeElapsedBuilderScopedTimer(
            service->getFastClockSource(),
            "Create storage engine lock file in the data directory",
            startupTimeElapsedBuilder);
        createLockFile(service);
    }

    const std::string dbpath = storageGlobalParams.dbpath;

    StorageRepairObserver::set(service, std::make_unique<StorageRepairObserver>(dbpath));
    auto repairObserver = StorageRepairObserver::get(service);

    if (storageGlobalParams.repair) {
        repairObserver->onRepairStarted();
    } else if (repairObserver->isIncomplete()) {
        LOGV2_FATAL_NOTRACE(50922,
                            "An incomplete repair has been detected! This is likely because a "
                            "repair operation unexpectedly failed before completing. MongoDB will "
                            "not start up again without --repair.");
    }

    if (auto existingStorageEngine = StorageEngineMetadata::getStorageEngineForPath(dbpath)) {
        if (storageGlobalParams.engineSetByUser) {
            // Verify that the name of the user-supplied storage engine matches the contents of
            // the metadata file.
            const StorageEngine::Factory* factory =
                getFactoryForStorageEngine(service, storageGlobalParams.engine);
            if (factory) {
                uassert(28662,
                        str::stream()
                            << "Cannot start server. Detected data files in " << dbpath
                            << " created by"
                            << " the '" << *existingStorageEngine << "' storage engine, but the"
                            << " specified storage engine was '" << factory->getCanonicalName()
                            << "'.",
                        factory->getCanonicalName() == *existingStorageEngine);
            }
        } else {
            // Otherwise set the active storage engine as the contents of the metadata file.
            LOGV2(22270,
                  "Storage engine to use detected by data files",
                  "dbpath"_attr = boost::filesystem::path(dbpath).generic_string(),
                  "storageEngine"_attr = *existingStorageEngine);
            storageGlobalParams.engine = *existingStorageEngine;
        }
    }

    const StorageEngine::Factory* factory =
        getFactoryForStorageEngine(service, storageGlobalParams.engine);

    uassert(18656,
            str::stream() << "Cannot start server with an unknown storage engine: "
                          << storageGlobalParams.engine,
            factory);

    uassert(28709,
            str::stream() << "Cannot start server. The 'enableEncryption' option"
                          << " is only supported by the wiredTiger storage engine",
            !encryptionGlobalParams.enableEncryption || storageGlobalParams.engine == "wiredTiger");

    if (storageGlobalParams.queryableBackupMode) {
        uassert(34368,
                str::stream() << "Server was started in queryable backup mode, but the configured "
                              << "storage engine, " << storageGlobalParams.engine
                              << ", does not support queryable backup mode",
                factory->supportsQueryableBackupMode());
    }

    std::unique_ptr<StorageEngineMetadata> metadata;
    if ((initFlags & StorageEngineInitFlags::kSkipMetadataFile) == StorageEngineInitFlags{}) {
        auto scopedTimer =
            createTimeElapsedBuilderScopedTimer(service->getFastClockSource(),
                                                "Get metadata describing storage engine",
                                                startupTimeElapsedBuilder);
        metadata = StorageEngineMetadata::forPath(dbpath);
    }

    // Validate options in metadata against current startup options.
    if (metadata.get()) {
        auto scopedTimer = createTimeElapsedBuilderScopedTimer(
            service->getFastClockSource(),
            "Validate options in metadata against current startup options",
            startupTimeElapsedBuilder);
        uassertStatusOK(factory->validateMetadata(*metadata, storageGlobalParams));
    }

    // This should be set once during startup.
    if ((initFlags & StorageEngineInitFlags::kForRestart) == StorageEngineInitFlags{}) {
        auto readTransactions = gConcurrentReadTransactions.load();
        auto writeTransactions = gConcurrentWriteTransactions.load();
        static constexpr auto DEFAULT_TICKETS_VALUE = 128;
        bool userSetConcurrency = false;

        userSetConcurrency = readTransactions != 0 || writeTransactions != 0;
        readTransactions = readTransactions == 0 ? DEFAULT_TICKETS_VALUE : readTransactions;
        writeTransactions = writeTransactions == 0 ? DEFAULT_TICKETS_VALUE : writeTransactions;

        if (userSetConcurrency) {
            // If the user manually set concurrency limits, then disable execution control
            // implicitly.
            gStorageEngineConcurrencyAdjustmentAlgorithm = "fixedConcurrentTransactions";
        }

        auto svcCtx = opCtx->getServiceContext();
        if (feature_flags::gFeatureFlagDeprioritizeLowPriorityOperations
                .isEnabledAndIgnoreFCVUnsafeAtStartup()) {
            std::unique_ptr<TicketHolderManager> ticketHolderManager;
#ifdef __linux__
            LOGV2_DEBUG(6902900, 1, "Using Priority Queue-based ticketing scheduler");

            auto lowPriorityBypassThreshold = gLowPriorityAdmissionBypassThreshold.load();
            ticketHolderManager = std::make_unique<TicketHolderManager>(
                svcCtx,
                std::make_unique<PriorityTicketHolder>(
                    readTransactions, lowPriorityBypassThreshold, svcCtx),
                std::make_unique<PriorityTicketHolder>(
                    writeTransactions, lowPriorityBypassThreshold, svcCtx));
#else
            LOGV2_DEBUG(7207201, 1, "Using semaphore-based ticketing scheduler");

            // PriorityTicketHolder is implemented using an equivalent mechanism to
            // std::atomic::wait which isn't available until C++20. We've implemented it in Linux
            // using futex calls. As this hasn't been implemented in non-Linux platforms we fallback
            // to the existing semaphore implementation even if the feature flag is enabled.
            //
            // TODO SERVER-72616: Remove the ifdefs once TicketPool is implemented with atomic
            // wait.
            ticketHolderManager = std::make_unique<TicketHolderManager>(
                svcCtx,
                std::make_unique<SemaphoreTicketHolder>(readTransactions, svcCtx),
                std::make_unique<SemaphoreTicketHolder>(writeTransactions, svcCtx));
#endif
            TicketHolderManager::use(svcCtx, std::move(ticketHolderManager));
        } else {
            auto ticketHolderManager = std::make_unique<TicketHolderManager>(
                svcCtx,
                std::make_unique<SemaphoreTicketHolder>(readTransactions, svcCtx),
                std::make_unique<SemaphoreTicketHolder>(writeTransactions, svcCtx));
            TicketHolderManager::use(svcCtx, std::move(ticketHolderManager));
        }
    }

    // Install this dbpath's key id (if any) and drop stale futureConfigured
    // left over from a previous dbpath in this process (FCBIS / storage
    // location switch). PSMDB-2253.
    encryption::WtKeyIds::instance().adoptFromStorageMetadata(metadata ? metadata->keyId()
                                                                       : nullptr);

    ScopeGuard guard([&] {
        auto& lockFile = StorageEngineLockFile::get(service);
        if (lockFile) {
            lockFile->close();
        }
    });
    auto& lockFile = StorageEngineLockFile::get(service);
    try {
        auto scopedTimer = createTimeElapsedBuilderScopedTimer(
            service->getFastClockSource(), "Create storage engine", startupTimeElapsedBuilder);
        if ((initFlags & StorageEngineInitFlags::kForRestart) == StorageEngineInitFlags{}) {
            auto storageEngine = std::unique_ptr<StorageEngine>(
                factory->create(opCtx, storageGlobalParams, lockFile ? &*lockFile : nullptr));
            service->setStorageEngine(std::move(storageEngine));
        } else {
            auto storageEngineChangeContext = StorageEngineChangeContext::get(service);
            auto token = storageEngineChangeContext->killOpsForStorageEngineChange(service);
            auto storageEngine = std::unique_ptr<StorageEngine>(
                factory->create(opCtx, storageGlobalParams, lockFile ? &*lockFile : nullptr));
            storageEngineChangeContext->changeStorageEngine(
                service, std::move(token), std::move(storageEngine));
        }
    } catch (const MasterKeyRotationCompleted&) {
        auto& keyIds = encryption::WtKeyIds::instance();
        auto decryption = keyIds.cloneDecryption();
        auto futureConfigured = keyIds.cloneFutureConfigured();
        invariant(decryption && futureConfigured);
        // Write metadata because KMIP master key ID has been updated.
        writeMetadata(std::move(metadata),
                      factory,
                      storageGlobalParams,
                      futureConfigured.get(),
                      initFlags,
                      service,
                      startupTimeElapsedBuilder);
        LOGV2(29111,
              "Rotated master encryption key",
              "oldKeyIdentifier"_attr = *decryption,
              "newKeyIdentifier"_attr = *futureConfigured);
        throw;
    }

    if (lockFile) {
        auto scopedTimer = createTimeElapsedBuilderScopedTimer(
            service->getFastClockSource(), "Write current PID to file", startupTimeElapsedBuilder);
        uassertStatusOK(lockFile->writePid());
    }

    // Write a new metadata file if it is not present.
    auto futureConfigured = encryption::WtKeyIds::instance().cloneFutureConfigured();
    writeMetadata(std::move(metadata),
                  factory,
                  storageGlobalParams,
                  futureConfigured.get(),
                  initFlags,
                  service,
                  startupTimeElapsedBuilder);

    guard.dismiss();

    if (lockFile && lockFile->createdByUncleanShutdown()) {
        return StorageEngine::LastShutdownState::kUnclean;
    } else {
        return StorageEngine::LastShutdownState::kClean;
    }
}

namespace {
void shutdownGlobalStorageEngineCleanly(ServiceContext* service,
                                        Status errorToReport,
                                        bool forRestart,
                                        bool memLeakAllowed) {
    auto storageEngine = service->getStorageEngine();
    invariant(storageEngine);
    // We always use 'forRestart' = false here because 'forRestart' = true is only appropriate if
    // we're going to restart controls on the same storage engine, which we are not here because we
    // are shutting the storage engine down. Additionally, we need to terminate any background
    // threads as they may be holding onto an OperationContext, as opposed to pausing them.
    StorageControl::stopStorageControls(service, errorToReport, /*forRestart=*/false);
    storageEngine->cleanShutdown(service, memLeakAllowed);
    auto& lockFile = StorageEngineLockFile::get(service);
    if (lockFile) {
        lockFile->clearPidAndUnlock();
        lockFile = boost::none;
    }
}
} /* namespace */

void shutdownGlobalStorageEngineCleanly(ServiceContext* service, bool memLeakAllowed) {
    shutdownGlobalStorageEngineCleanly(
        service,
        {ErrorCodes::ShutdownInProgress, "The storage catalog is being closed."},
        /*forRestart=*/false,
        memLeakAllowed);
}

StorageEngine::LastShutdownState reinitializeStorageEngine(
    OperationContext* opCtx,
    StorageEngineInitFlags initFlags,
    std::function<void()> changeConfigurationCallback) {
    auto service = opCtx->getServiceContext();
    opCtx->recoveryUnit()->abandonSnapshot();
    // Tell storage engine to free memory since the process is not exiting.
    shutdownGlobalStorageEngineCleanly(
        service,
        {ErrorCodes::InterruptedDueToStorageChange, "The storage engine is being reinitialized."},
        /*forRestart=*/true,
        /*memLeakAllowed=*/false);
    opCtx->setRecoveryUnit(std::make_unique<RecoveryUnitNoop>(),
                           WriteUnitOfWork::RecoveryUnitState::kNotInUnitOfWork);
    changeConfigurationCallback();
    auto lastShutdownState =
        initializeStorageEngine(opCtx, initFlags | StorageEngineInitFlags::kForRestart);
    StorageControl::startStorageControls(service);
    return lastShutdownState;
}

namespace {

void createLockFile(ServiceContext* service) {
    auto& lockFile = StorageEngineLockFile::get(service);
    try {
        lockFile.emplace(storageGlobalParams.dbpath);
    } catch (const std::exception& ex) {
        uassert(28596,
                str::stream() << "Unable to determine status of lock file in the data directory "
                              << storageGlobalParams.dbpath << ": " << ex.what(),
                false);
    }
    const bool wasUnclean = lockFile->createdByUncleanShutdown();
    const auto openStatus = lockFile->open();
    if (openStatus == ErrorCodes::IllegalOperation) {
        lockFile = boost::none;
    } else {
        uassertStatusOK(openStatus);
    }

    if (wasUnclean) {
        LOGV2_WARNING(22271,
                      "Detected unclean shutdown - Lock file is not empty",
                      "lockFile"_attr = lockFile->getFilespec());
    }
}

using FactoryMap = std::map<std::string, std::unique_ptr<StorageEngine::Factory>>;

auto storageFactories = ServiceContext::declareDecoration<FactoryMap>();

}  // namespace

void registerStorageEngine(ServiceContext* service,
                           std::unique_ptr<StorageEngine::Factory> factory) {
    // No double-registering.
    invariant(!getFactoryForStorageEngine(service, factory->getCanonicalName()));

    // Some sanity checks: the factory must exist,
    invariant(factory);

    // and all factories should be added before we pick a storage engine.
    invariant(!service->getStorageEngine());

    auto name = factory->getCanonicalName().toString();
    storageFactories(service).emplace(name, std::move(factory));
}

bool isRegisteredStorageEngine(ServiceContext* service, StringData name) {
    return getFactoryForStorageEngine(service, name);
}

StorageEngine::Factory* getFactoryForStorageEngine(ServiceContext* service, StringData name) {
    const auto result = storageFactories(service).find(name.toString());
    if (result == storageFactories(service).end()) {
        return nullptr;
    }
    return result->second.get();
}

Status validateStorageOptions(
    ServiceContext* service,
    const BSONObj& storageEngineOptions,
    std::function<Status(const StorageEngine::Factory* const, const BSONObj&)> validateFunc) {

    BSONObjIterator storageIt(storageEngineOptions);
    while (storageIt.more()) {
        BSONElement storageElement = storageIt.next();
        StringData storageEngineName = storageElement.fieldNameStringData();
        if (storageElement.type() != mongo::Object) {
            return Status(ErrorCodes::BadValue,
                          str::stream() << "'storageEngine." << storageElement.fieldNameStringData()
                                        << "' has to be an embedded document.");
        }

        if (auto factory = getFactoryForStorageEngine(service, storageEngineName)) {
            Status status = validateFunc(factory, storageElement.Obj());
            if (!status.isOK()) {
                return status;
            }
        } else {
            return Status(ErrorCodes::InvalidOptions,
                          str::stream() << storageEngineName
                                        << " is not a registered storage engine for this server");
        }
    }
    return Status::OK();
}

Status validateUserCollectionStorageOptions(ServiceContext* service,
                                            const BSONObj& storageEngineOptions) {
    return validateStorageOptions(service, storageEngineOptions, [](const auto& f, const auto& o) {
        return f->validateUserCollectionStorageOptions(o);
    });
}

Status validateUserIndexStorageOptions(ServiceContext* service,
                                       const BSONObj& storageEngineOptions) {
    return validateStorageOptions(service, storageEngineOptions, [](const auto& f, const auto& o) {
        return f->validateUserIndexStorageOptions(o);
    });
}

namespace {
BSONArray storageEngineList(ServiceContext* service) {
    if (!service)
        return BSONArray();

    BSONArrayBuilder engineArrayBuilder;

    for (const auto& nameAndFactory : storageFactories(service)) {
        engineArrayBuilder.append(nameAndFactory.first);
    }

    return engineArrayBuilder.arr();
}
}  // namespace

void appendStorageEngineList(ServiceContext* service, BSONObjBuilder* result) {
    result->append("storageEngines", storageEngineList(service));
}

namespace {

class StorageClientObserver final : public ServiceContext::ClientObserver {
public:
    void onCreateClient(Client* client) override{};
    void onDestroyClient(Client* client) override{};
    void onCreateOperationContext(OperationContext* opCtx) {
        // Use a fully fledged lock manager even when the storage engine is not set.
        opCtx->setLockState(std::make_unique<LockerImpl>(opCtx->getServiceContext()));

        auto service = opCtx->getServiceContext();

        // There are a few cases where we don't have a storage engine available yet when creating an
        // operation context.
        // 1. During startup, we create an operation context to allow the storage engine
        //    initialization code to make use of the lock manager.
        // 2. There are unit tests that create an operation context before initializing the storage
        //    engine.
        // 3. Unit tests that use an operation context but don't require a storage engine for their
        //    testing purpose.
        auto storageEngine = service->getStorageEngine();
        if (!storageEngine) {
            return;
        }
        opCtx->setRecoveryUnit(std::unique_ptr<RecoveryUnit>(storageEngine->newRecoveryUnit()),
                               WriteUnitOfWork::RecoveryUnitState::kNotInUnitOfWork);
    }
    void onDestroyOperationContext(OperationContext* opCtx) {}
};

ServiceContext::ConstructorActionRegisterer registerStorageClientObserverConstructor{
    "RegisterStorageClientObserverConstructor", [](ServiceContext* service) {
        service->registerClientObserver(std::make_unique<StorageClientObserver>());
    }};

}  // namespace
}  // namespace mongo

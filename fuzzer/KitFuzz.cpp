/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4; fill-column: 100 -*- */
/*
 * Copyright the Collabora Online contributors.
 *
 * SPDX-License-Identifier: MPL-2.0
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include "config.h"

#include "SetupKitEnvironment.hpp"
#include "JailUtil.hpp"
#include <fuzzer/Common.hpp>
#include <kit/Kit.hpp>
#include <kit/KitWebSocket.hpp>
#include <common/ConfigUtil.hpp>

#include <cstdlib>
#include <string_view>
#include <sysexits.h>
#include <thread>

extern std::shared_ptr<KitWebSocketHandler> FuzzKitWebSocketHandler;
std::shared_ptr<Document> Document;

class ConfigLayer : public Poco::Util::LayeredConfiguration
{
};

static ConfigLayer conf;

bool initializeKit()
{
    const char* docPath = std::getenv("DOC");
    if (docPath == nullptr)
    {
        fprintf(stderr, "Error: The document path must be set in the DOC envar.\n");
        exit(1);
    }

    ::setenv("COOL_LOGLEVEL", "error", 1);

    // Initialize the config subsystem.
    const std::unordered_map<std::string, std::string>& defAppConfig =
        ConfigUtil::getDefaultAppConfig();

    // Set default values, in case they are missing from the config file.
    Poco::AutoPtr<ConfigUtil::AppConfigMap> defConfig(new ConfigUtil::AppConfigMap(defAppConfig));
    conf.addWriteable(defConfig, 100); // Lowest priority

    // This caches some oft-used settings and must come after overriding.
    ConfigUtil::initialize(&conf);

    const std::string childRoot = "/home/ash/prj/lo/online/fuzzer/jails/";
    const std::string jailId = Util::rng::getFilename(16);
    const std::string configId;
    const std::string sysTemplate = "/home/ash/prj/lo/systemplate";
    const std::string loTemplate = "/home/ash/prj/master/instdir";
    const std::string UserInterface;

    setupKitEnvironment(UserInterface);

    // Initialize LoKit
    if (!globalPreinit(loTemplate))
    {
        LOG_FTL("Failed to preinit lokit.");
        Util::forcedExit(EX_SOFTWARE);
    }

    // Link the network and system files in sysTemplate, if possible.
    JailUtil::SysTemplate::setupDynamicFiles(sysTemplate);

    // Make dev/[u]random point to the writable devices in tmp/dev/.
    JailUtil::SysTemplate::setupRandomDeviceLinks(sysTemplate);

    // Update the dynamic files as necessary.
    const bool sysTemplateIncomplete = !JailUtil::SysTemplate::updateDynamicFiles(sysTemplate);

    std::thread(
        [childRoot, jailId, configId, sysTemplate, loTemplate, sysTemplateIncomplete]
        {
            constexpr bool useMountNamespaces = false;
            constexpr bool queryVersion = false;
            constexpr bool DisplayVersion = false;
            constexpr size_t spareKitId = 1;
            constexpr bool noCapabilities = true;
            lokit_main(childRoot, jailId, configId, sysTemplate, loTemplate, noCapabilities, true,
                       useMountNamespaces, queryVersion, DisplayVersion, sysTemplateIncomplete,
                       spareKitId);
        })
        .detach();

    while (!FuzzKitWebSocketHandler)
    {
        std::this_thread::yield();
    }

    constexpr std::string_view sessionMsg =
        "session 001 %2Ftmp%2FUnitSyntheticLok7ed72386_empty.ods 001";

    FuzzKitWebSocketHandler->handleMessage(
        std::vector<char>(sessionMsg.data(), sessionMsg.data() + sessionMsg.size()));

    const std::string docURI = "file://" + std::string(docPath);
    const std::string loadMsg =
        "child-001 load url=" + docURI + " jail=" + docURI + " xjail=" + docURI +
        " verifyHost=false authorid=LocalUser0 xauthorid=LocalUser0 author=LocalUser#0 "
        "xauthor=LocalUser#0 readonly=0 enableMacrosExecution=false macroSecurityLevel=1";
    FuzzKitWebSocketHandler->handleMessage(
        std::vector<char>(loadMsg.data(), loadMsg.data() + loadMsg.size()));

    Document = FuzzKitWebSocketHandler->getDocument();
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static bool initialized [[maybe_unused]] = fuzzer::DoInitialization() && initializeKit();

    try
    {
        // for (size_t i = 0; i < size; ++i)
        {
            // FuzzKitWebSocketHandler->handleMessage(
            Document->handleKitQueueMessage(std::vector<char>(
                reinterpret_cast<const char*>(data), reinterpret_cast<const char*>(data) + size));
        }
    }
    catch (const std::exception&)
    {
        // If we caught it, no need to try longer suffixes.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */

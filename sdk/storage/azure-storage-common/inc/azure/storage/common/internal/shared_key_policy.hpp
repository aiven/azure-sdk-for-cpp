// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include "azure/storage/common/storage_credential.hpp"

#include <azure/core/credentials/credentials.hpp>
#include <azure/core/http/policies/policy.hpp>

#include <memory>
#include <string>

namespace Azure { namespace Storage { namespace _internal {

  class SharedKeyPolicy : public Core::Http::Policies::HttpPolicy {
  public:
    explicit SharedKeyPolicy(std::shared_ptr<StorageSharedKeyCredential> credential)
        : m_credential(std::move(credential))
    {
    }

    ~SharedKeyPolicy() override {}

    std::unique_ptr<HttpPolicy> Clone() const override
    {
      return std::make_unique<SharedKeyPolicy>(m_credential);
    }

    std::unique_ptr<Core::Http::RawResponse> Send(
        Core::Http::Request& request,
        Core::Http::Policies::NextHttpPolicy nextPolicy,
        Core::Context const& context) const override
    {
      std::string const signature = GetSignature(request);
      if (signature.empty())
      {
        throw Core::Credentials::AuthenticationException(
            "Failed to sign the request: the signature is empty.");
      }
      request.SetHeader("Authorization", "SharedKey " + m_credential->AccountName + ":" + signature);
      return nextPolicy.Send(request, context);
    }

  protected:
    /**
     * @brief Computes the signature of a string to sign, in base64. The default signs it with
     * the account key. An override may obtain the signature elsewhere; it reports a failure by
     * throwing or by returning an empty string, and the request is not sent.
     */
    virtual std::string GetSignature(const std::string& string_to_sign) const;

    std::string GetSignature(const Core::Http::Request& request) const;

    std::shared_ptr<StorageSharedKeyCredential> m_credential;
  };

}}} // namespace Azure::Storage::_internal

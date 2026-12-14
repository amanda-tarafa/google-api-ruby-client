# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

require 'addressable/uri'
require "faraday"
require "faraday/follow_redirects"
require 'uri'

module Google
  module Apis
    module Core
      # Customized version of the FollowRedirects middleware that does not
      # trigger on 308 (resumable uploads) and validates redirect target URLs.
      class FollowRedirectsMiddleware < Faraday::FollowRedirects::Middleware
        ALLOWED_SCHEMES = %w[http https].freeze
        private_constant :ALLOWED_SCHEMES

        INVALID_LOCATION_PATTERN = /\A[[:space:]]|[[:space:]]\z|[[:cntrl:]]/.freeze
        private_constant :INVALID_LOCATION_PATTERN

        def follow_redirect?(env, response)
          super && response.status != 308 && allowed_redirect_target?(env, response)
        end

        private

        def update_env(env, request_body, response)
          new_env = super
          normalize_scheme!(new_env[:url])
          new_env
        end

        def allowed_redirect_target?(env, response)
          !resolve_redirect_target(env[:url], response['location']).nil?
        end

        def resolve_redirect_target(from_url, location)
          return nil unless from_url
          return nil unless location.is_a?(String) && !location.empty?
          return nil unless location.valid_encoding?
          return nil if location.match?(INVALID_LOCATION_PATTERN)

          from_scheme = from_url.scheme&.downcase
          return nil unless ALLOWED_SCHEMES.include?(from_scheme)

          escaped = safe_escape(location)
          return nil if escaped.empty?

          _, raw_userinfo, raw_host, raw_port, = URI::RFC3986_PARSER.split(escaped)
          return nil if escaped.start_with?('//') && raw_host.to_s.empty?
          return nil unless raw_userinfo.nil?
          return nil unless valid_raw_port?(raw_port)

          target_url = from_url + escaped
          return nil unless valid_target_url?(from_scheme, target_url)

          target_url
        rescue URI::Error, Addressable::URI::InvalidURIError, ArgumentError, EncodingError
          nil
        end

        def valid_target_url?(from_scheme, target_url)
          target_scheme = target_url.scheme&.downcase
          return false unless ALLOWED_SCHEMES.include?(target_scheme)
          return false if from_scheme == 'https' && target_scheme != 'https'
          return false if target_url.host.to_s.empty?
          return false if userinfo_present?(target_url)

          port = target_url.port
          return false if port && (!port.is_a?(Integer) || !(1..65_535).cover?(port))

          true
        end

        def valid_raw_port?(raw_port)
          return true if raw_port.nil? || raw_port.empty?

          raw_port.match?(/\A\d+\z/) && (1..65_535).cover?(raw_port.to_i)
        end

        def userinfo_present?(uri)
          (uri.respond_to?(:userinfo) && !uri.userinfo.nil?) ||
            (uri.respond_to?(:user) && !uri.user.nil?) ||
            (uri.respond_to?(:password) && !uri.password.nil?)
        end

        def normalize_scheme!(url)
          return unless url&.scheme
          return if url.scheme == 'http' || url.scheme == 'https'

          url.scheme = url.scheme.downcase
        end
      end

      Faraday::Response.register_middleware(follow_redirects_google_apis_core: FollowRedirectsMiddleware)

      # Customized subclass of Faraday::Response with additional capabilities
      # needed by older versions of some downstream dependencies.
      class Response < Faraday::Response
        # Compatibility alias.
        # Earlier versions based on the old `httpclient` gem used `HTTP::Message`,
        # which defined the `header` field that some clients, notably
        # google-cloud-storage, depend on.
        # Faraday's `headers` isn't an exact replacement because its values are
        # single strings whereas `HTTP::Message` values are arrays, but
        # google-cloud-storage already passes the result through `Array()` so this
        # should work sufficiently.
        alias header headers
      end
    end
  end
end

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
      # trigger on 308 (resumable uploads), validates redirect target URLs,
      # enforces RFC 9110 method and body rules, strips sensitive headers
      # cross-origin, and restricts cross-origin redirects unless
      # `allow_cross_origin: true` is passed.
      #
      # @example Allowing cross-origin bodyless GET/HEAD redirects
      #   faraday.response :follow_redirects_google_apis_core,
      #                    limit: 5, allow_cross_origin: true
      class FollowRedirectsMiddleware < Faraday::FollowRedirects::Middleware
        ALLOWED_SCHEMES = %w[http https].freeze
        private_constant :ALLOWED_SCHEMES

        INVALID_LOCATION_PATTERN = /\A[[:space:]]|[[:space:]]\z|[[:cntrl:]]/.freeze
        private_constant :INVALID_LOCATION_PATTERN

        CROSS_ORIGIN_ALLOWED_METHODS = %i[get head].freeze
        private_constant :CROSS_ORIGIN_ALLOWED_METHODS

        LEGACY_REDIRECT_ALLOWED_METHODS = %i[get head post].freeze
        private_constant :LEGACY_REDIRECT_ALLOWED_METHODS

        ENTITY_FRAMING_HEADERS = %w[
          content-length
          content-type
          transfer-encoding
          x-http-method-override
        ].freeze
        private_constant :ENTITY_FRAMING_HEADERS

        CONDITIONAL_HEADERS = %w[
          if-match
          if-none-match
          if-modified-since
          if-unmodified-since
          if-range
        ].freeze
        private_constant :CONDITIONAL_HEADERS

        CROSS_ORIGIN_STRIPPED_HEADERS = %w[
          authorization
          proxy-authorization
          cookie
          cookie2
          host
          referer
          x-http-method-override
          metadata-flavor
          x-google-metadata-request
          x-serverless-authorization
          x-goog-api-key
          x-goog-user-project
          x-goog-request-params
          x-goog-iap-jwt-assertion
          x-goog-cloud-target-resource
        ].freeze
        private_constant :CROSS_ORIGIN_STRIPPED_HEADERS

        CROSS_ORIGIN_STRIPPED_HEADER_PREFIXES = %w[
          if-
          x-goog-iam-
          x-goog-encryption-
          x-goog-copy-source-encryption-
          x-aws-ec2-metadata-token
        ].freeze
        private_constant :CROSS_ORIGIN_STRIPPED_HEADER_PREFIXES

        def follow_redirect?(env, response)
          super && response.status != 308 && allowed_redirect_target?(env, response)
        end

        private

        def update_env(env, request_body, response)
          from_url = env[:url]
          original_method = env[:method]
          previously_crossed = crossed_origin?(env)

          copied_env = env.is_a?(Faraday::Env) ? Faraday::Env.from(env) : env
          new_env = super(copied_env, request_body, response)
          normalize_scheme!(new_env[:url])

          crossed_origin = previously_crossed || !same_origin?(from_url, new_env[:url])
          new_env[:google_apis_crossed_origin] = true if crossed_origin

          convert_to_get = convert_to_get_on_redirect?(original_method, response.status)
          body_dropped = !request_body.nil? && new_env[:body].nil?
          strip_entity_headers = convert_to_get || body_dropped
          if strip_entity_headers
            new_env[:method] = :get if convert_to_get
            new_env[:body] = nil
            new_env[:request_body] = nil
          end

          clean_redirect_headers!(
            new_env,
            strip_entity_headers: strip_entity_headers,
            cross_origin: crossed_origin
          )

          new_env
        end

        def clear_authorization_header(env, _from_url, _to_url)
          env
        end

        def allowed_redirect_target?(env, response)
          from_url = env[:url]
          target_url = resolve_redirect_target(from_url, response['location'])
          return false unless target_url

          cross_origin = crossed_origin?(env) || !same_origin?(from_url, target_url)
          return false if cross_origin && (@options.nil? || @options[:allow_cross_origin] != true)

          allowed_redirect_method?(
            env[:method],
            response.status,
            cross_origin,
            extract_request_body(env)
          )
        end

        def allowed_redirect_method?(method, status, cross_origin, request_body)
          if cross_origin
            return CROSS_ORIGIN_ALLOWED_METHODS.include?(method) && !non_empty_body?(request_body)
          end

          case status
          when 303
            true
          when 301, 302
            LEGACY_REDIRECT_ALLOWED_METHODS.include?(method)
          when 307
            true
          else
            false
          end
        end

        def convert_to_get_on_redirect?(method, status)
          return false if CROSS_ORIGIN_ALLOWED_METHODS.include?(method)

          status == 303 || ((status == 301 || status == 302) && method == :post)
        end

        def clean_redirect_headers!(env, strip_entity_headers:, cross_origin:)
          headers = env[:request_headers]
          return unless headers

          duped = nil
          headers.keys.each do |name|
            downcased = name.to_s.downcase
            remove = CONDITIONAL_HEADERS.include?(downcased) ||
                     (strip_entity_headers && ENTITY_FRAMING_HEADERS.include?(downcased)) ||
                     (cross_origin && sensitive_cross_origin_header?(downcased))
            next unless remove

            duped ||= (env[:request_headers] = headers.dup)
            duped.delete(name)
          end
        end

        def sensitive_cross_origin_header?(downcased_name)
          CROSS_ORIGIN_STRIPPED_HEADERS.include?(downcased_name) ||
            CROSS_ORIGIN_STRIPPED_HEADER_PREFIXES.any? { |prefix| downcased_name.start_with?(prefix) }
        end

        def crossed_origin?(env)
          env[:google_apis_crossed_origin] == true
        end

        def extract_request_body(env)
          return env.request_body if env.respond_to?(:request_body)

          env.key?(:request_body) ? env[:request_body] : env[:body]
        end

        def non_empty_body?(body)
          !(body.nil? || (body.is_a?(String) && body.empty?))
        end

        def same_origin?(from, to)
          return false unless from && to && from.scheme && to.scheme && from.host && to.host
          return false unless from.scheme.casecmp?(to.scheme)

          from_port = normalized_port(from)
          to_port = normalized_port(to)
          return false unless from_port&.positive? && to_port&.positive? && from_port == to_port

          from_host = canonical_host(from)
          to_host = canonical_host(to)
          !from_host.nil? && !to_host.nil? && from_host == to_host
        rescue Addressable::URI::InvalidURIError,
               Addressable::IDNA::InvalidLabel,
               Addressable::IDNA::PunycodeBadInput,
               Addressable::IDNA::PunycodeBigOutput,
               Addressable::IDNA::PunycodeOverflow,
               ArgumentError,
               EncodingError
          false
        end

        def canonical_host(uri)
          host = if uri.respond_to?(:normalized_host)
                   uri.normalized_host
                 else
                   Addressable::URI.new(host: uri.host).normalized_host
                 end
          host&.downcase
        end

        def normalized_port(uri)
          port = uri.respond_to?(:inferred_port) ? uri.inferred_port : uri.port
          return port if port
          return 80 if uri.scheme&.casecmp?('http')
          return 443 if uri.scheme&.casecmp?('https')

          nil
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

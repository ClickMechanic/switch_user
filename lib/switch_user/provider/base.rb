require 'digest'
require 'active_support/security_utils'

module SwitchUser
  module Provider
    class Base
      def current_users_without_scope
        SwitchUser.available_scopes.inject([]) do |users, scope|
          user = current_user(scope)
          users << user if user
          users
        end
      end

      def login_exclusive(user, args)
        requested_scope = args.fetch(:scope, :user).to_sym

        logout_all
        login(user, requested_scope)
      end

      def login_inclusive(user, args)
        requested_scope = args.fetch(:scope, :user).to_sym

        logout(requested_scope)
        login(user, requested_scope)
      end

      def logout_all
        SwitchUser.available_scopes.each do |scope|
          logout(scope)
        end
      end

      # Attributes that change when an account's credentials are revoked
      # (password change, Devise salt rotation). The remembered account is
      # only trusted while the digest stored beside its id still matches.
      REVOCATION_SECRET_METHODS = [
        :authenticatable_salt,
        :password_digest,
        :crypted_password,
        :encrypted_password
      ].freeze

      def original_user
        user_identifier = @controller.session[:original_user_scope_identifier]
        return if user_identifier.blank?

        user = UserLoader.prepare(:scope_identifier => user_identifier).user
        return if user.nil?
        return unless revocation_digest_matches?(user)
        return if user.respond_to?(:active_for_authentication?) && !user.active_for_authentication?

        user
      end

      def original_user=(user)
        user_type       = user.class.to_s.underscore
        user_identifier = "#{user_type}_#{user.id}"

        @controller.session[:original_user_scope_identifier] = user_identifier
        @controller.session[:original_user_revocation_digest] = revocation_digest(user)
      end

      def remember_current_user(remember)
        if remember
          self.original_user = current_user
        else
          clear_original_user
        end
      end

      def clear_original_user
        @controller.session.delete(:original_user_scope_identifier)
        @controller.session.delete(:original_user_revocation_digest)
      end

      def current_user?(user, scope = :user)
        current_user(scope) == user
      end

      private

      def revocation_secret_method(user)
        REVOCATION_SECRET_METHODS.find { |method| user.respond_to?(method) }
      end

      def revocation_digest(user)
        method = revocation_secret_method(user)
        return unless method

        secret = user.public_send(method)
        Digest::SHA256.hexdigest(secret.to_s) unless secret.blank?
      end

      def revocation_digest_matches?(user)
        # Models with no credential attribute have nothing to bind to.
        return true unless revocation_secret_method(user)

        expected = revocation_digest(user)
        stored   = @controller.session[:original_user_revocation_digest].to_s
        return false if expected.nil? || stored.bytesize != expected.bytesize

        ActiveSupport::SecurityUtils.secure_compare(stored, expected)
      end

    end
  end
end

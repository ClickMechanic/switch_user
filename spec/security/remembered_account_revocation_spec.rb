# Exercises the documented switch-back path: an administrator is remembered,
# then the remembered account's Devise revocation secret changes or the
# account is locked, or the session contains only that account's id.
# The switch request must not sign the caller in as another user.
#
# The Warden session below follows the published session steps so the
# administrator's own login is revoked the way Devise revokes it. It is not
# the system under test. SwitchUser::Provider::Devise, the controller, and
# UserLoader are.

require "fileutils"
require "rails"
require "action_controller/railtie"
require "active_record/railtie"
require "switch_user"

ENV["RAILS_ENV"] = "test"

# Warden::SessionSerializer#store / #fetch and Warden::Proxy#user, #set_user,
# and #logout (warden 1.2.6). Serialization is
# Devise::Models::Authenticatable.serialize_into_session /
# serialize_from_session (devise 4.2.1): [to_key, authenticatable_salt].
# The activatable hook logs out and throws :warden when
# active_for_authentication? is false (devise 4.2.1, lib/devise/hooks/activatable.rb).
class DeviseSessionSerializer
  def initialize(env)
    @env = env
  end

  def store(user, scope)
    return unless user

    session[key_for(scope)] = [user.to_key, user.authenticatable_salt]
    DeviseWardenProxy.authenticated_ids << user.id
  end

  def fetch(scope)
    key = session[key_for(scope)]
    return unless key

    raw_key, salt = key
    record = self.class.deserialize(raw_key, salt)
    delete(scope) unless record
    record
  end

  def delete(scope)
    session.delete(key_for(scope))
  end

  def self.deserialize(raw_key, salt)
    id = raw_key.is_a?(Array) ? raw_key.first : raw_key
    record = User.find_by(id: id)
    record if record && record.authenticatable_salt == salt
  end

  private

  def key_for(scope)
    "warden.user.#{scope}.key"
  end

  def session
    @env["rack.session"]
  end
end

class DeviseWardenProxy
  class << self
    attr_accessor :authenticated_ids
  end
  self.authenticated_ids = []

  def initialize(env)
    @env = env
    @users = {}
  end

  def session_serializer
    @session_serializer ||= DeviseSessionSerializer.new(@env)
  end

  def set_user(user, opts = {})
    scope = opts[:scope] || :user
    @users[scope] = user
    session_serializer.store(user, scope) unless opts[:event] == :fetch

    if user.respond_to?(:active_for_authentication?) && !user.active_for_authentication?
      logout(scope)
      throw :warden, scope: scope
    end

    user
  end

  def user(argument = {})
    opts = argument.is_a?(Hash) ? argument : { scope: argument }
    scope = opts[:scope] || :user
    return @users[scope] if @users.key?(scope)

    fetched = session_serializer.fetch(scope)
    @users[scope] = fetched ? set_user(fetched, opts.merge(event: :fetch)) : nil
  end

  def logout(*scopes)
    if scopes.empty?
      scopes = @users.keys
      @env["rack.session"].to_hash.keys.each { |key| @env["rack.session"].delete(key) }
      @users.clear
      return
    end

    scopes.each do |scope|
      @users.delete(scope)
      session = @env["rack.session"]
      session.delete("warden.user.#{scope}.session")
      session_serializer.delete(scope)
    end
  end
end

# Warden::Manager catches throw :warden around the application (warden 1.2.6).
class DeviseWardenMiddleware
  def initialize(app)
    @app = app
  end

  def call(env)
    env["warden"] = DeviseWardenProxy.new(env)
    result = catch(:warden) { @app.call(env) }
    result.is_a?(Array) ? result : [401, { "content-type" => "text/plain" }, ["unauthenticated"]]
  end
end

module RememberedAccountApp
  class Application < Rails::Application
    config.load_defaults 8.1
    config.eager_load = false
    config.cache_classes = true
    config.secret_key_base = "remembered-account-spec-secret-key-base"
    config.action_dispatch.show_exceptions = :none
    config.action_controller.allow_forgery_protection = false
    config.active_support.deprecation = :stderr
    config.log_level = :fatal
    config.hosts.clear
    config.middleware.use DeviseWardenMiddleware
    routes.append do
      post "devise_sign_in", to: "session_probe#devise_sign_in"
      post "session_sign_in", to: "session_probe#session_sign_in"
      post "session_sign_out", to: "session_probe#session_sign_out"
      get "who", to: "session_probe#who"
      get "after-switch", to: "session_probe#who"
      get "remembered-identifier", to: "session_probe#remembered_identifier"
    end
  end
end

class ApplicationController < ActionController::Base
  def warden
    request.env.fetch("warden")
  end

  def current_user
    User.find_by(id: session[SwitchUser.session_key])
  end
end

class SessionProbeController < ApplicationController
  def devise_sign_in
    warden.set_user(User.find(params[:id]), scope: :user)
    head :ok
  end

  def session_sign_in
    session[SwitchUser.session_key] = params[:id]
    head :ok
  end

  def session_sign_out
    session[SwitchUser.session_key] = nil
    head :ok
  end

  def who
    user = SwitchUser::Provider.init(self).current_user
    render plain: user ? user.id.to_s : "none"
  end

  def remembered_identifier
    render plain: session[:original_user_scope_identifier].to_s
  end
end

class User < ActiveRecord::Base
  # Devise::Models::DatabaseAuthenticatable#authenticatable_salt (devise 4.2.1).
  def authenticatable_salt
    encrypted_password[0, 29] if encrypted_password
  end

  # Devise::Models::Lockable#active_for_authentication? (devise 4.2.1).
  def active_for_authentication?
    locked_at.nil?
  end
end

Rails.application.initialize!

database_path = Rails.root.join("tmp/remembered_account_revocation.sqlite3")
FileUtils.mkdir_p(database_path.dirname)
FileUtils.rm_f(database_path)
ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: database_path.to_s)
ActiveRecord::Schema.define do
  create_table :users do |t|
    t.string :email
    t.string :encrypted_password
    t.boolean :admin, default: false, null: false
    t.boolean :super_admin, default: false, null: false
    t.datetime :locked_at
  end
end

require "rspec/rails"

RSpec.configure do |config|
  config.use_transactional_fixtures = false
end

RSpec.describe "Remembered account revocation", type: :request do
  before do
    SwitchUser.generate_routes = false
    SwitchUser.provider = :devise
    SwitchUser.switch_back = true
    SwitchUser.login_exclusive = true
    SwitchUser.helper_with_guest = false
    SwitchUser.available_users = { user: lambda { User.all } }
    SwitchUser.available_users_identifiers = { user: :id }
    SwitchUser.available_users_names = { user: :email }
    SwitchUser.redirect_path = lambda { |_, _| "/after-switch" }
    # Documented production guard (README "Switch Back").
    SwitchUser.controller_guard = lambda { |current_user, _request, original_user|
      current_user && current_user.admin? || original_user && original_user.super_admin?
    }
    SwitchUser.view_guard = SwitchUser.controller_guard
    DeviseWardenProxy.authenticated_ids = []
    User.delete_all
  end

  let(:salt_before) { "revocation-secret-before-change-placeholder" }
  let(:salt_after) { "revocation-secret-after-change-placeholder" }

  let(:administrator) do
    User.create!(
      email: "admin@example.com",
      encrypted_password: salt_before,
      admin: true,
      super_admin: true
    )
  end

  let(:victim) do
    User.create!(
      email: "victim@example.com",
      encrypted_password: salt_before,
      admin: false,
      super_admin: false
    )
  end

  def remember_devise_administrator
    post "/devise_sign_in", params: { id: administrator.id }
    expect(response).to have_http_status(:ok)
    get "/switch_user/remember_user", params: { remember: "true" }
    expect(response).to be_redirect
  end

  def switch_to_victim
    DeviseWardenProxy.authenticated_ids = []
    begin
      get "/switch_user", params: { scope_identifier: "user_#{victim.id}" }
    rescue ActionController::RoutingError
      nil
    end
  end

  def signed_in_id
    get "/who"
    expect(response).to have_http_status(:ok)
    response.body
  end

  describe "Devise provider" do
    it "still allows switch-back while the remembered revocation secret matches" do
      remember_devise_administrator

      get "/switch_user", params: { scope_identifier: "user_#{victim.id}" }

      expect(response).to be_redirect
      expect(signed_in_id).to eq(victim.id.to_s)
    end

    it "does not sign in as the chosen user after the remembered account's revocation secret changes" do
      remember_devise_administrator
      administrator.update!(encrypted_password: salt_after)

      expect(signed_in_id).to eq("none")

      switch_to_victim

      expect(DeviseWardenProxy.authenticated_ids).not_to include(victim.id)
      expect(signed_in_id).not_to eq(victim.id.to_s)
    end

    it "does not sign in as the chosen user when the remembered account is locked" do
      remember_devise_administrator
      administrator.update!(locked_at: Time.now.utc)

      # The first request runs Devise's activatable hook, which drops the
      # Warden user and leaves the remembered id in the same session.
      get "/switch_user", params: { scope_identifier: "user_#{victim.id}" }
      expect(response).to have_http_status(:unauthorized)

      switch_to_victim

      expect(DeviseWardenProxy.authenticated_ids).not_to include(victim.id)
      expect(signed_in_id).not_to eq(victim.id.to_s)
    end

    it "does not accept a session that contains only the remembered account id" do
      administrator
      victim
      cookie_key, forged = forge_session_cookie(
        "original_user_scope_identifier" => "user_#{administrator.id}"
      )
      jar = ActionDispatch::Integration::Session.new(Rails.application)
      jar.host! "www.example.com"
      jar.cookies[cookie_key] = forged

      jar.get "/remembered-identifier"
      expect(jar.response.body).to eq("user_#{administrator.id}")

      DeviseWardenProxy.authenticated_ids = []
      begin
        jar.get "/switch_user", params: { scope_identifier: "user_#{victim.id}" }
      rescue ActionController::RoutingError
        nil
      end
      jar.get "/who"

      expect(DeviseWardenProxy.authenticated_ids).not_to include(victim.id)
      expect(jar.response.body).not_to eq(victim.id.to_s)
    end

    it "does not sign in as the chosen user through inclusive login after the revocation secret changes" do
      SwitchUser.login_exclusive = false
      remember_devise_administrator
      administrator.update!(encrypted_password: salt_after)

      expect(signed_in_id).to eq("none")
      switch_to_victim

      expect(DeviseWardenProxy.authenticated_ids).not_to include(victim.id)
      expect(signed_in_id).not_to eq(victim.id.to_s)
    end

    it "does not sign in as the chosen user when devise stores the sign-in and the revocation secret changes" do
      SwitchUser.provider = { name: :devise, store_sign_in: true }
      remember_devise_administrator
      administrator.update!(encrypted_password: salt_after)

      expect(signed_in_id).to eq("none")
      switch_to_victim

      expect(DeviseWardenProxy.authenticated_ids).not_to include(victim.id)
      expect(signed_in_id).not_to eq(victim.id.to_s)
    end
  end

  describe "session provider" do
    before do
      SwitchUser.provider = :session
    end

    it "does not sign in as the chosen user after the remembered account's revocation secret changes" do
      post "/session_sign_in", params: { id: administrator.id }
      get "/switch_user/remember_user", params: { remember: "true" }
      post "/session_sign_out"
      administrator.update!(encrypted_password: salt_after)

      expect(signed_in_id).to eq("none")
      switch_to_victim

      expect(signed_in_id).not_to eq(victim.id.to_s)
    end

    it "does not sign in as the chosen user when the remembered account is locked" do
      post "/session_sign_in", params: { id: administrator.id }
      get "/switch_user/remember_user", params: { remember: "true" }
      post "/session_sign_out"
      administrator.update!(locked_at: Time.now.utc)

      switch_to_victim

      expect(signed_in_id).not_to eq(victim.id.to_s)
    end
  end

  def forge_session_cookie(session_hash)
    cookie_key = Rails.application.config.session_options.fetch(:key)
    salt = Rails.application.config.action_dispatch.authenticated_encrypted_cookie_salt
    secret = Rails.application.key_generator.generate_key(
      salt,
      ActiveSupport::MessageEncryptor.key_len("aes-256-gcm")
    )
    encryptor = ActiveSupport::MessageEncryptor.new(
      secret,
      cipher: "aes-256-gcm",
      serializer: ActiveSupport::MessageEncryptor::NullSerializer
    )
    dumped = ActiveSupport::JSON.encode(session_hash.merge("session_id" => SecureRandom.hex(16)))
    [cookie_key, encryptor.encrypt_and_sign(dumped, purpose: "cookie.#{cookie_key}")]
  end
end

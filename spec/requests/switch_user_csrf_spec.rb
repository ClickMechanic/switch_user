require "spec_helper"

# These examples specify the safe behavior. They fail while switch_user still
# changes the session from a GET, or from a POST that has no authenticity token.
RSpec.describe "Switch user cross-site request forgery", :type => :request do
  let(:admin) { User.create!(:email => "admin@example.com", :admin => true) }
  let(:customer) { User.create!(:email => "customer@example.com", :admin => false) }

  before do
    SwitchUser.reset_config
    SwitchUser.provider = :session
    SwitchUser.redirect_path = lambda { |_, _| "/dummy/open" }
    draw_routes_including_gem
    enable_standard_rails_forgery_protection
  end

  after(:context) do
    draw_original_test_routes
  end

  describe "documented production guard (signed-in admin)" do
    before do
      allow(Rails.env).to receive(:production?).and_return(true)
      SwitchUser.controller_guard = lambda { |current_user, _request|
        Rails.env.production? && current_user && current_user.admin?
      }
      SwitchUser.view_guard = lambda { |current_user, _request|
        Rails.env.production? && current_user && current_user.admin?
      }
    end

    it "does not replace the admin session when a GET names another account" do
      sign_in(admin)
      attempt { get "/switch_user", :params => { :scope_identifier => "user_#{customer.id}" } }
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not replace the admin session when that GET is a cross-site top-level navigation" do
      sign_in(admin)
      attempt do
        get "/switch_user",
            :params => { :scope_identifier => "user_#{customer.id}" },
            :headers => {
              "Origin" => "https://attacker.example",
              "Referer" => "https://attacker.example/switch.html",
              "Sec-Fetch-Site" => "cross-site",
              "Sec-Fetch-Mode" => "navigate",
              "Sec-Fetch-Dest" => "document"
            }
      end
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not sign the browser out when a GET omits scope_identifier" do
      sign_in(admin)
      attempt { get "/switch_user" }
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not sign the browser out when a GET sends a blank scope_identifier" do
      sign_in(admin)
      attempt { get "/switch_user", :params => { :scope_identifier => "" } }
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not sign the browser out when a GET names an unknown scope" do
      sign_in(admin)
      attempt { get "/switch_user", :params => { :scope_identifier => "client_1" } }
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not sign the browser out when a GET names a missing user" do
      sign_in(admin)
      attempt { get "/switch_user", :params => { :scope_identifier => "user_999999" } }
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not replace the admin session on GET when login is inclusive" do
      SwitchUser.login_exclusive = false
      sign_in(admin)
      attempt { get "/switch_user", :params => { :scope_identifier => "user_#{customer.id}" } }
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not record the signed-in account when a GET asks to remember the user" do
      SwitchUser.switch_back = true
      sign_in(admin)
      attempt { get "/switch_user/remember_user", :params => { :remember => "true" } }
      expect(session["original_user_scope_identifier"]).to be_nil
    end

    it "does not forget a recorded account when a GET asks to clear it" do
      SwitchUser.switch_back = true
      sign_in(admin)
      store_original("user_#{admin.id}")
      attempt { get "/switch_user/remember_user", :params => { :remember => "false" } }
      expect(session["original_user_scope_identifier"]).to eq("user_#{admin.id}")
    end

    it "does not switch accounts on a POST that has no authenticity token" do
      sign_in(admin)
      attempt do
        post "/switch_user",
             :params => { :scope_identifier => "user_#{customer.id}" },
             :headers => { "Origin" => "https://attacker.example" }
      end
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not sign the browser out on a POST that has no authenticity token" do
      sign_in(admin)
      attempt do
        post "/switch_user",
             :params => { :scope_identifier => "" },
             :headers => { "Origin" => "https://attacker.example" }
      end
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not remember the account on a POST that has no authenticity token" do
      SwitchUser.switch_back = true
      sign_in(admin)
      attempt do
        post "/switch_user/remember_user",
             :params => { :remember => "true" },
             :headers => { "Origin" => "https://attacker.example" }
      end
      expect(session["original_user_scope_identifier"]).to be_nil
    end

    it "does not clear the recorded account on a POST that has no authenticity token" do
      SwitchUser.switch_back = true
      sign_in(admin)
      store_original("user_#{admin.id}")
      attempt do
        post "/switch_user/remember_user",
             :params => { :remember => "false" },
             :headers => { "Origin" => "https://attacker.example" }
      end
      expect(session["original_user_scope_identifier"]).to eq("user_#{admin.id}")
    end

    it "signs in the named account on a same-origin POST with the authenticity token" do
      sign_in(admin)
      post "/switch_user", :params => {
        :scope_identifier => "user_#{customer.id}",
        :authenticity_token => authenticity_token
      }
      expect(session["user_id"]).to eq(customer.id)
    end

    it "signs the browser out on a same-origin POST with a blank scope_identifier and the authenticity token" do
      sign_in(admin)
      post "/switch_user", :params => {
        :scope_identifier => "",
        :authenticity_token => authenticity_token
      }
      expect(session["user_id"]).to be_nil
    end

    it "records the signed-in account on a same-origin POST with the authenticity token" do
      SwitchUser.switch_back = true
      sign_in(admin)
      post "/switch_user/remember_user", :params => {
        :remember => "true",
        :authenticity_token => authenticity_token
      }
      expect(session["original_user_scope_identifier"]).to eq("user_#{admin.id}")
    end

    it "clears the recorded account on a same-origin POST with the authenticity token" do
      SwitchUser.switch_back = true
      sign_in(admin)
      store_original("user_#{admin.id}")
      post "/switch_user/remember_user", :params => {
        :remember => "false",
        :authenticity_token => authenticity_token
      }
      expect(session["original_user_scope_identifier"]).to be_nil
    end

    it "still refuses the POST when the signed-in user is not an admin" do
      sign_in(customer)
      attempt do
        post "/switch_user", :params => {
          :scope_identifier => "user_#{admin.id}",
          :authenticity_token => authenticity_token
        }
      end
      expect(session["user_id"]).to eq(customer.id)
    end

    it "renders the widget as a token-protected POST instead of a GET navigation" do
      SwitchUser.switch_back = true
      sign_in(admin)
      get "/dummy/open"
      body = response.body.to_s

      expect(body).not_to include("location.href")
      expect(body).not_to match(/switch_user\?/)
      expect(body).to include("authenticity_token")
      expect(body).to match(/method="post"/)
      expect(body).to match(/action="[^"]*\/switch_user"/)
      expect(body).to match(/action="[^"]*\/switch_user\/remember_user"/)
    end
  end

  describe "default development guard" do
    before do
      allow(Rails.env).to receive(:development?).and_return(true)
    end

    it "does not replace the session when a GET names another account" do
      sign_in(admin)
      attempt { get "/switch_user", :params => { :scope_identifier => "user_#{customer.id}" } }
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not sign the browser out when a GET omits scope_identifier" do
      sign_in(admin)
      attempt { get "/switch_user" }
      expect(session["user_id"]).to eq(admin.id)
    end

    it "does not record the signed-in account when a GET asks to remember the user" do
      SwitchUser.switch_back = true
      sign_in(admin)
      attempt { get "/switch_user/remember_user", :params => { :remember => "true" } }
      expect(session["original_user_scope_identifier"]).to be_nil
    end
  end

  def store_original(identifier)
    post "/dummy/store_original", :params => {
      :identifier => identifier,
      :authenticity_token => authenticity_token
    }
    expect(session["original_user_scope_identifier"]).to eq(identifier)
  end

  def sign_in(user)
    post "/login", :params => { :id => user.id, :authenticity_token => authenticity_token }
    expect(session["user_id"]).to eq(user.id)
  end

  def authenticity_token
    get "/dummy/csrf"
    response.body
  end

  def attempt
    yield
  rescue ActionController::RoutingError, ActionController::InvalidAuthenticityToken, AbstractController::ActionNotFound
    nil
  end

  def enable_standard_rails_forgery_protection
    ApplicationController.allow_forgery_protection = true
    filters = ApplicationController._process_action_callbacks.map(&:filter)
    return if filters.include?(:verify_authenticity_token)

    ApplicationController.protect_from_forgery :with => :exception
  end

  def capture_gem_routes
    route_set = Rails.application.routes
    captured = nil
    route_set.define_singleton_method(:draw) { |&block| captured = block }
    load File.expand_path("../../config/routes.rb", __dir__)
    captured
  ensure
    if route_set.singleton_class.method_defined?(:draw)
      route_set.singleton_class.send(:remove_method, :draw)
    end
  end

  def draw_routes_including_gem
    captured = capture_gem_routes
    Rails.application.routes.draw do
      get "dummy/protected", :to => "dummy#protected"
      get "dummy/open", :to => "dummy#open"
      get "dummy/csrf", :to => "dummy#csrf"
      post "login", :to => "dummy#login"
      post "dummy/store_original", :to => "dummy#store_original"
      get "logout", :to => "dummy#logout"
      get "authenticated", :to => "dummy#authenticated"
      instance_exec(&captured) if captured
    end
  end

  def draw_original_test_routes
    Rails.application.routes.draw do
      get "dummy/protected", :to => "dummy#protected"
      get "dummy/open", :to => "dummy#open"
      post "login", :to => "dummy#login"
      get "logout", :to => "dummy#logout"
      get "authenticated", :to => "dummy#authenticated"
      get :switch_user, :to => "switch_user#set_current_user"
      get "switch_user/remember_user", :to => "switch_user#remember_user"
    end
  end
end

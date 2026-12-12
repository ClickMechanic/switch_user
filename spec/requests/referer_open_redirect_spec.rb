require "spec_helper"

# The gem default return path is :back whenever HTTP_REFERER is present
# (SwitchUser.reset_config). These examples drive the real switch and
# remember actions and require the browser to stay on the application host.
# They fail while that referer is copied into the Location header.
RSpec.describe "switch user referer redirect", :type => :request do
  let(:application_host) { "www.example.com" }
  let(:admin) { User.create!(:email => "admin@example.com", :admin => true) }
  let(:customer) { User.create!(:email => "customer@example.com", :admin => false) }

  def expect_application_redirect
    expect(response).to be_redirect
    location = response.headers["Location"]
    host = URI.parse(location).host
    expect(host).to eq(application_host),
      "expected Location to stay on #{application_host}, got #{location}"
  end

  # README production configuration: only an administrator in production
  # may impersonate, and redirect_path is left at the gem default.
  def use_production_admin_guard
    SwitchUser.controller_guard = lambda do |current_user, request|
      Rails.env == "production" && current_user.admin?
    end
    allow(Rails).to receive(:env).and_return(ActiveSupport::StringInquirer.new("production"))
  end

  before do
    SwitchUser.reset_config
    SwitchUser.provider = :session
  end

  after do
    SwitchUser.reset_config
  end

  describe "GET /switch_user with the default return path" do
    before do
      use_production_admin_guard
      post "/login", :params => { :id => admin.id }
    end

    it "keeps the browser on the application after clearing the session" do
      get "/switch_user", :headers => { "Referer" => "https://evil.example/phish" }

      expect(session["user_id"]).to be_nil
      expect_application_redirect
    end

    it "keeps the browser on the application after switching to another user" do
      get "/switch_user",
        :params => { :scope_identifier => "user_#{customer.id}" },
        :headers => { "Referer" => "https://evil.example/" }

      expect(session["user_id"]).to eq(customer.id)
      expect_application_redirect
    end

    it "rejects an http referer on a different host" do
      get "/switch_user", :headers => { "Referer" => "http://evil.example/login" }

      expect(session["user_id"]).to be_nil
      expect_application_redirect
    end

    it "rejects a protocol-relative referer" do
      get "/switch_user", :headers => { "Referer" => "//evil.example/phish" }

      expect_application_redirect
    end

    it "rejects a referer whose host only prefixes the application host" do
      get "/switch_user",
        :headers => { "Referer" => "https://www.example.com.evil.example/phish" }

      expect_application_redirect
    end

    it "still returns to a same-host referer" do
      get "/switch_user",
        :headers => { "Referer" => "http://www.example.com/dummy/open" }

      expect(session["user_id"]).to be_nil
      expect_application_redirect
    end
  end

  describe "GET /switch_user/remember_user with the default return path" do
    before do
      use_production_admin_guard
      SwitchUser.switch_back = true
      post "/login", :params => { :id => admin.id }
    end

    it "keeps the browser on the application after remembering the current user" do
      get "/switch_user/remember_user",
        :params => { :remember => "true" },
        :headers => { "Referer" => "https://evil.example/account" }

      expect(session["original_user_scope_identifier"]).to eq("user_#{admin.id}")
      expect_application_redirect
    end

    it "keeps the browser on the application after forgetting the remembered user" do
      get "/switch_user/remember_user",
        :params => { :remember => "true" },
        :headers => { "Referer" => "http://www.example.com/dummy/open" }
      get "/switch_user/remember_user",
        :params => { :remember => "false" },
        :headers => { "Referer" => "https://evil.example/account" }

      expect(session["original_user_scope_identifier"]).to be_nil
      expect_application_redirect
    end

    it "keeps the browser on the application when switch_back is disabled" do
      SwitchUser.switch_back = false

      get "/switch_user/remember_user",
        :params => { :remember => "true" },
        :headers => { "Referer" => "//evil.example/account" }

      expect(session["original_user_scope_identifier"]).to be_nil
      expect_application_redirect
    end
  end

  describe "default development guard" do
    it "keeps the browser on the application when the shipped guard allows the request" do
      allow(Rails).to receive(:env).and_return(ActiveSupport::StringInquirer.new("development"))

      get "/switch_user", :headers => { "Referer" => "https://evil.example/phish" }

      expect_application_redirect
    end
  end
end

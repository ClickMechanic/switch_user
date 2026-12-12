if SwitchUser.generate_routes
  Rails.application.routes.draw do
    post :switch_user, :to => 'switch_user#set_current_user'
    post 'switch_user/remember_user', :to => 'switch_user#remember_user'
  end
end

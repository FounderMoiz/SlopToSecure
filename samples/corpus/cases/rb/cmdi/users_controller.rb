class UsersController < ApplicationController
  def act
    system("ping -c 1 #{params[:v]}")
  end
end

class UsersController < ApplicationController
  def act
    User.where("name = '#{params[:v]}'")
  end
end

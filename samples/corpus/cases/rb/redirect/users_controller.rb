class UsersController < ApplicationController
  def act
    redirect_to params[:v]
  end
end

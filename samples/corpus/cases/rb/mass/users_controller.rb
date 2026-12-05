class UsersController < ApplicationController
  def act
    User.create(params.permit!)
  end
end

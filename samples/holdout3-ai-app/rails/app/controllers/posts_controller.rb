class PostsController < ApplicationController
  def index
    @posts = Post.where("title LIKE '%#{params[:q]}%'")
  end

  def update
    @post = Post.find(params[:id])
    @post.update(params[:post].permit!)
    redirect_to params[:return_to]
  end
end

package com.network.netlink.util;

import java.util.function.Function;

public sealed interface Result<T, E> permits Result.Success, Result.Failure {

    boolean isSuccess();
    boolean isFailure();
    T getOrThrow();

    <U> Result<U, E> map(Function<? super T, ? extends U> mapper);
    <U> Result<U, E> flatMap(Function<? super T, ? extends Result<U, E>> mapper);
    <F> Result<T, F> mapFailure(Function<? super E, ? extends F> mapper);

    record Success<T, E>(T value) implements Result<T, E> {
        @Override public boolean isSuccess() { return true; }
        @Override public boolean isFailure() { return false; }
        @Override public T getOrThrow() { return value; }

        @Override
        @SuppressWarnings("unchecked")
        public <U> Result<U, E> map(Function<? super T, ? extends U> mapper) {
            try {
                return new Success<>(mapper.apply(value));
            } catch (Exception e) {
                return (Result<U, E>) new Failure<>(e);
            }
        }

        @Override
        @SuppressWarnings("unchecked")
        public <U> Result<U, E> flatMap(Function<? super T, ? extends Result<U, E>> mapper) {
            try {
                return mapper.apply(value);
            } catch (Exception e) {
                return (Result<U, E>) new Failure<>(e);
            }
        }

        @Override
        @SuppressWarnings("unchecked")
        public <F> Result<T, F> mapFailure(Function<? super E, ? extends F> mapper) {
            return (Result<T, F>) this;
        }
    }

    record Failure<T, E>(E error) implements Result<T, E> {
        @Override public boolean isSuccess() { return false; }
        @Override public boolean isFailure() { return true; }
        @Override public T getOrThrow() {
            if (error instanceof Throwable t) {
                if (t instanceof RuntimeException re) throw re;
                throw new RuntimeException(t);
            }
            throw new IllegalStateException("Operation failed with error: " + error);
        }

        @Override
        @SuppressWarnings("unchecked")
        public <U> Result<U, E> map(Function<? super T, ? extends U> mapper) {
            return (Result<U, E>) this;
        }

        @Override
        @SuppressWarnings("unchecked")
        public <U> Result<U, E> flatMap(Function<? super T, ? extends Result<U, E>> mapper) {
            return (Result<U, E>) this;
        }

        @Override
        public <F> Result<T, F> mapFailure(Function<? super E, ? extends F> mapper) {
            return new Failure<>(mapper.apply(error));
        }
    }

    static <T, E> Result<T, E> success(T value) {
        return new Success<>(value);
    }

    static <T, E> Result<T, E> failure(E error) {
        return new Failure<>(error);
    }
}